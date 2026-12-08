//! Collapsible Right-Hand `SplitView::inspector` contextual detail pane (`⌥⌘I` / `Ctrl+Alt+I`).
//!
//! Displays rich, wrap-safe details and direct actions for the currently selected item in
//! Apps Uninstaller, Cleaner, Developer Cleanup, Space Lens, Recovery, Coding Agents, and Optimize.

use broomie_core::analyzer::RemnantConfidence;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, GitRepoOptimizePreset, ProjectActivityStatus, RiskLevel,
};
use broomie_core::monitor::{AgentRole, AgentState, ReapAction};
use broomie_core::recovery::{DestinationCheck, PreviewKind, Recoverability, ValidationLevel};
use broomie_core::{Language, OptimizationAction};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_pick};
use rune::{El, ScrollSpec, SurfaceFit, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar, Switch, glyphs};

use crate::components::inspector::{
    callout_banner, copyable_command_box_localized, deletion_mode_bar_for_mode, empty_state,
    h_divider, kv_row, neutral_badge, risk_badge, status_pill,
};
use crate::state::{
    AppsSubView, CleanerSubView, DevCachesSubView, DiskSubView, FolderPickTarget, GuiAction,
    GuiSection, GuiState, GuiToastLevel, LargeFileCategory, RecoveryInspectorTarget,
    RecoverySubTab, classify_dev_ecosystem, format_activity, format_agent_role, format_agent_state,
    format_agent_storage_kind, format_app_source, format_bytes, format_cleaner_category,
    format_deletion_mode_localized, format_elevation_plan_command, format_optimization_category,
    format_optimization_risk, format_recoverability, format_remnant_confidence_localized,
    format_remnant_kind, format_remnant_kind_detail, format_remnant_kind_localized,
    format_snapshot_provider, format_validation_level, friendly_orphan_title_localized,
    is_likely_protected_large_path, orphan_location_root,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the contextual right-hand inspector body for the active [`GuiSection`].
pub fn render_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let (title, body) = match state.section {
        GuiSection::AppsStartup if state.apps_subview == AppsSubView::Orphans => (
            tr(lang, "gui.apps.orphans_inspector_title"),
            render_orphan_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::AppsStartup => (
            tr(lang, "gui.detail.app_details"),
            render_app_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Cleaner => (
            tr(lang, "gui.detail.item_details"),
            render_cleaner_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::DevCaches => (
            tr(lang, "dev.inspector_title"),
            render_dev_caches_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Agents => (
            tr(lang, "gui.detail.agent_process"),
            render_agent_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Disk if state.disk_subview == DiskSubView::LargeOld => (
            tr(lang, "gui.disk.file_details"),
            render_large_file_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Disk => (
            tr_pick(lang, "Collector Basket", "Giỏ dọn dẹp"),
            render_disk_basket_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Recovery => (
            tr(lang, "recovery.inspector.title"),
            render_recovery_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Optimize => (
            tr(lang, "gui.detail.recommendation"),
            render_optimize_inspector(state, theme, lang, dispatch),
        ),
        _ => (
            tr(lang, "gui.detail.inspector"),
            empty_state(
                theme,
                "inspector-empty-generic",
                tr(lang, "gui.detail.select_an_item"),
                tr(lang, "gui.detail.click_any_row_to_inspect"),
            ),
        ),
    };

    col()
        .key("right-inspector-pane")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(
            row()
                .w_full()
                .h(48.0)
                .px(16.0)
                .center_y()
                .child(text(title).font(theme.ty_section).color(k.c.text_base))
                .child(spacer())
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleInspector);
                        })
                        .build(k)
                        .label(tr(lang, "inspector.close_btn"))
                        .key("inspector-close-btn"),
                ),
        )
        .child(h_divider(theme))
        .child(
            col()
                .key("inspector-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .padding(14.0)
                .gap(12.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(body)
                .scroll_bar(k)
                .clip_fade(0.0, 6.0, 0.0, 12.0),
        )
}

fn render_app_inspector<S: GuiHost>(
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
                    tr_args(
                        lang,
                        "gui.detail.item_s",
                        &[
                            &forced_remnants.len().to_string(),
                            &format_bytes(total_forced_bytes),
                        ],
                    ),
                    true,
                ))
                .child(
                    text(tr_args(
                        lang,
                        "gui.detail.remnant_s",
                        &[
                            tr(lang, "apps.forced_uninstall"),
                            &forced_remnants.len().to_string(),
                        ],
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
        .map(|dt| dt.format("%Y-%m-%d").to_string())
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
                            text(tr_pick(lang, "App", "Ứng dụng"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text(format_bytes(app_size))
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
                            text(format_bytes(total_footprint))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base),
                        ),
                ),
        )
        .child(h_divider(theme))
        .child(kv_row(
            theme,
            tr(lang, "gui.apps.filter_source"),
            format_app_source(app.source),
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
            tr_pick(lang, "Installed", "Ngày cài"),
            installed_str,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.detail.remnants"),
            tr_args(
                lang,
                "gui.detail.item_s",
                &[&remnants.len().to_string(), &format_bytes(remnants_size)],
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
            text(format!(
                "{} ({} remnant(s))",
                tr(lang, "apps.factory_reset"),
                reset_remnants.len()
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
                    .child(neutral_badge(theme, format_remnant_kind(rem.kind)))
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
                text(tr_args(
                    lang,
                    "gui.detail.remnant_s",
                    &[
                        tr(lang, "apps.forced_uninstall"),
                        &forced_remnants.len().to_string(),
                    ],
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
                        text(format_bytes(rem.size_bytes))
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
                text(format!("Post-Uninstall References ({ref_app})"))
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

fn render_orphan_inspector<S: GuiHost>(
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
        format!("{} ({:.1}%)", format_bytes(entry.size_bytes), share_pct)
    } else {
        format_bytes(entry.size_bytes)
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
            tr_pick(lang, "Location", "Vị trí"),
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

fn render_cleaner_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    if let Some(entry) = state.selected_browser_domain_entry() {
        return render_domain_inspector(state, theme, lang, entry, dispatch);
    }

    let items = match state.cleaner_subview {
        CleanerSubView::CloudStorage => state.filtered_cloud_clean_items(),
        CleanerSubView::ExternalVolume => state.sorted_external_items(),
        _ => state.filtered_cleaner_items(),
    };
    let focused = state
        .selected_cleaner_item_id
        .as_deref()
        .and_then(|sel| {
            state
                .scan_summary
                .as_ref()
                .and_then(|s| s.items.iter().find(|i| i.id == sel))
                .or_else(|| state.external_items.iter().find(|i| i.id == sel))
        })
        .or_else(|| {
            items.iter().copied().find(|i| {
                state.selected_clean_ids.contains(&i.id)
                    || state.selected_external_ids.contains(&i.id)
            })
        })
        .or_else(|| items.first().copied());

    let Some(item) = focused else {
        return empty_state(
            theme,
            "inspector-cleaner-empty",
            tr(lang, "gui.detail.no_item_selected"),
            tr(lang, "gui.detail.select_any_scan_item_or"),
        );
    };

    let method_label = match &item.method {
        CleanMethod::FileDelete => "File / Directory Delete",
        CleanMethod::NativeRecycleBin => "Native OS Recycle Bin",
        CleanMethod::CliCommand { .. } => "Managed Cleaner Command",
        CleanMethod::SqliteVacuum => "SQLite VACUUM",
        CleanMethod::SqliteDomainPrune { .. } => "Domain-Allowlisted SQLite Prune",
        CleanMethod::CloudDehydrate => "Cloud Dehydrate (Evict Local SSD Blocks)",
    };

    let mut content = col().w_full().min_w(0.0).gap(10.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(&item.label)
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .wrap()
                    .grow(1.0),
            )
            .child(risk_badge(theme, item.risk)),
    );
    if state.ui_mode.is_power() {
        content = content.child(kv_row(
            theme,
            tr_pick(lang, "Cleaner", "Trình dọn"),
            &item.cleaner_id,
            true,
        ));
    }
    content = content
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.path"),
            item.path.display().to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.size"),
            format_bytes(item.size_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.files"),
            item.file_count.to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.category"),
            format_cleaner_category(item.category),
            false,
        ));
    if state.ui_mode.is_power() {
        content = content.child(kv_row(
            theme,
            tr(lang, "dev.inspector.method"),
            method_label,
            false,
        ));
    }
    content = content.child(kv_row(
        theme,
        tr(lang, "gui.modal.confirm_mode"),
        format_deletion_mode_localized(lang, state.deletion_mode),
        false,
    ));

    if !item.active_pids.is_empty() {
        let pids = item
            .active_pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        content = content.child(status_pill(
            theme,
            tr_fmt(
                lang,
                "gui.detail.locked_by_active_pid_s",
                &[("pids", &pids)],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }

    if let Some(plan) = &item.requires_elevation {
        content = content.child(kv_row(
            theme,
            tr(lang, "gui.detail.elevation_reason"),
            &plan.description,
            false,
        ));
        if state.ui_mode.is_power() {
            content = content.child(copyable_command_box_localized(
                theme,
                lang,
                "cleaner-inspector-elevate-cmd",
                &format_elevation_plan_command(plan),
                tr(lang, "gui.detail.elevated_command_copied"),
                dispatch,
            ));
        }
    }

    if matches!(item.method, CleanMethod::CloudDehydrate) {
        content = content
            .child(status_pill(
                theme,
                tr(lang, "cloud.status_dehydrate_safe"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .child(
                text(tr(lang, "cloud.safety_note"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    }

    if let Some(notes) = &item.notes {
        content = content.child(kv_row(theme, tr(lang, "inspector.notes"), notes, false));
    }
    content.key("cleaner-inspector")
}

fn render_domain_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    entry: &broomie_core::cleaners::DomainStorageEntry,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let allowlisted = entry.is_allowlisted || state.is_domain_allowlisted(&entry.domain);
    let dom = entry.domain.clone();

    let mut badges = row().w_full().min_w(0.0).gap(6.0).flex_wrap().center_y();
    for browser in &entry.browsers {
        badges = badges.child(neutral_badge(theme, browser));
    }
    if allowlisted {
        badges = badges.child(status_pill(
            theme,
            tr(lang, "privacy_domains.protected"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ));
    } else if entry.is_suggested_login {
        badges = badges.child(status_pill(
            theme,
            tr(lang, "privacy_domains.suggested"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    } else {
        badges = badges.child(neutral_badge(
            theme,
            tr(lang, "privacy_domains.unprotected"),
        ));
    }

    col()
        .key("domain-storage-inspector")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(&entry.domain)
                        .font(theme.ty_page_title)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectBrowserDomain(None));
                        })
                        .build(k)
                        .label(tr(lang, "inspector.clear_domain"))
                        .key("domain-inspector-clear-btn"),
                ),
        )
        .child(badges)
        .child(h_divider(theme))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.total_footprint"),
            format_bytes(entry.total_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.cookies"),
            entry.cookie_count.to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.history"),
            entry.history_count.to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.local_storage"),
            format_bytes(entry.local_storage_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.indexed_db"),
            format_bytes(entry.indexed_db_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.service_worker"),
            format_bytes(entry.service_worker_bytes),
            true,
        ))
        .child(h_divider(theme))
        .child(
            Button::new(if allowlisted {
                tr(lang, "privacy_domains.unprotect_btn")
            } else {
                tr(lang, "privacy_domains.protect_btn")
            })
            .variant(if allowlisted {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Submit
            })
            .control_size(ControlSize::Regular)
            .icon(if allowlisted {
                &glyphs::CLOSE
            } else {
                &glyphs::LOCK
            })
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleDomainAllowlist(dom.clone()));
            })
            .build(k)
            .w_full()
            .key("domain-inspector-allowlist-btn"),
        )
}

fn render_agent_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(node) = state.selected_agent_node() else {
        return empty_state(
            theme,
            "inspector-agent-empty",
            tr(lang, "gui.detail.no_agent_selected"),
            tr(lang, "gui.detail.select_a_coding_agent_process"),
        );
    };

    let pid = node.pid;
    let role_str = match node.role {
        AgentRole::AcpAdapter => tr(lang, "agents.role_acp"),
        AgentRole::SandboxRuntime => tr(lang, "agents.role_sandbox"),
        AgentRole::AgentDaemon => tr(lang, "agents.role_daemon"),
        other => format_agent_role(other),
    };

    let state_fg = theme.agent_state_color(node.state);
    let (state_bg, state_border) = match node.state {
        AgentState::Active => (k.c.success.bg, k.c.success.border),
        AgentState::TrueZombie | AgentState::OrphanedHelper => (k.c.warning.bg, k.c.warning.border),
        AgentState::Runaway => (k.c.danger.bg, k.c.danger.border),
    };

    let mut header_row = row()
        .w_full()
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!("{} ({})", node.name, node.pid))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0),
        )
        .child(status_pill(
            theme,
            format_agent_state(node.state),
            state_fg,
            state_bg,
            state_border,
        ));
    if matches!(
        node.role,
        AgentRole::AcpAdapter | AgentRole::SandboxRuntime | AgentRole::AgentDaemon
    ) {
        header_row = header_row.child(
            status_pill(theme, role_str, k.c.info.fg, k.c.info.bg, k.c.info.border)
                .key("agent-inspector-role-badge"),
        );
    }

    col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(header_row)
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.harness"),
            &node.harness_id,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.role"),
            role_str,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.pid_ppid"),
            format!(
                "{} / {}",
                node.pid,
                node.ppid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "—".to_string())
            ),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.cpu_ram"),
            format!(
                "{:.1}% · {}",
                node.cpu_percent,
                format_bytes(node.memory_bytes)
            ),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.cwd"),
            node.cwd
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.git"),
            node.git_branch.as_deref().unwrap_or("—"),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.ports"),
            if node.listening_ports.is_empty() {
                "—".to_string()
            } else {
                node.listening_ports
                    .iter()
                    .map(|p| format!(":{p}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.reason"),
            &node.reason,
            false,
        ))
        .child(h_divider(theme))
        .child({
            let mut btns = col()
                .w_full()
                .gap(6.0)
                .child(
                    Button::new(tr(lang, "gui.agents.graceful_kill"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::GracefulKill { pid },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-graceful-kill-btn"),
                )
                .child(
                    Button::new(tr(lang, "gui.agents.force_tree_kill"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::ForceTreeKill { pid },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-force-kill-btn"),
                );
            if let Some(parent_pid) = node.ppid {
                btns = btns.child(
                    Button::new(tr(lang, "gui.agents.reap_zombie_parent"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(node.state != AgentState::TrueZombie)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::ReapZombieParent {
                                        zombie_pid: pid,
                                        parent_pid,
                                        force_parent_kill: false,
                                    },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-reap-zombie-parent-btn"),
                );
            }
            btns.child(
                Button::new(tr(lang, "gui.agents.dry_run_signal"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestReapAgents {
                                action: ReapAction::GracefulKill { pid },
                                dry_run: true,
                            },
                        );
                    })
                    .build(k)
                    .w_full()
                    .key("agent-dry-run-btn"),
            )
        })
        .key("agent-inspector")
}

fn render_large_file_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let filtered_len = state.filtered_large_files_with_bucket_len();
    let entry = state
        .large_inspect_path
        .as_ref()
        .and_then(|p| state.large_files.iter().find(|e| &e.path == p))
        .or_else(|| {
            state.widgets.large_files_table.cursor().and_then(|cur| {
                (0..filtered_len)
                    .filter_map(|i| state.filtered_large_file_with_bucket_at(i))
                    .find(|f| f.path.to_string_lossy() == cur)
            })
        })
        .or_else(|| state.filtered_large_file_with_bucket_at(0));

    let Some(entry) = entry else {
        return empty_state(
            theme,
            "inspector-large-empty",
            tr(lang, "gui.detail.select_an_item"),
            tr(lang, "gui.detail.click_any_row_to_inspect"),
        );
    };

    let path = entry.path.clone();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_else(|| tr(lang, "gui.disk.large_file"))
        .to_string();
    let cat = LargeFileCategory::from_entry(entry);
    let protected = is_likely_protected_large_path(&path);
    let is_cloud = entry.is_cloud_placeholder;
    let selected = state.is_large_file_selected(&path);

    let mut badges = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .child(neutral_badge(theme, tr(lang, cat.i18n_key())));
    if protected {
        badges = badges.child(status_pill(
            theme,
            tr(lang, "gui.disk.protected_badge"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }
    if is_cloud {
        let label = format!(
            "{} · {}",
            entry.cloud_provider.as_deref().unwrap_or("Cloud"),
            tr(lang, "gui.disk.cloud_only_local_zero")
        );
        badges = badges.child(status_pill(
            theme,
            label,
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    let size_value = if is_cloud {
        tr(lang, "gui.disk.cloud_only_local_zero").to_string()
    } else {
        format_bytes(entry.local_bytes())
    };
    let modified_str = entry.modified_at.format("%Y-%m-%d %H:%M").to_string();

    let mut content = col()
        .key("inspector-large-file-details")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(file_name)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(badges)
        .child(h_divider(theme))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.path"),
            path.display().to_string(),
            true,
        ))
        .child(kv_row(theme, tr(lang, "gui.sort.size"), size_value, true));

    if is_cloud {
        content = content.child(kv_row(
            theme,
            tr(lang, "space_lens.basis_apparent"),
            tr_args(
                lang,
                "gui.disk.cloud_size_suffix",
                &[&format_bytes(entry.size_bytes)],
            ),
            true,
        ));
    }

    content = content
        .child(kv_row(
            theme,
            tr(lang, "gui.disk.age_field"),
            tr_args(lang, "gui.disk.day_s", &[&entry.age_days.to_string()]),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.disk.col_modified"),
            modified_str,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "delete_mode.label"),
            format_deletion_mode_localized(lang, state.deletion_mode),
            false,
        ));

    if is_cloud {
        content = content.child(callout_banner(
            theme,
            "inspector-large-cloud-note",
            tr(lang, "space_lens.basket_risk_cloud_title"),
            tr(lang, "gui.disk.quick_look_cloud_disabled"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
            Vec::new(),
        ));
    }

    let p_reveal = path.clone();
    let p_preview = path.clone();
    let p_toggle = path.clone();
    let p_clean = path;

    content
        .child(h_divider(theme))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .child(
                    Button::new(tr(lang, "gui.charts.reveal_in_file_manager"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&glyphs::FOLDER)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RevealPath(p_reveal.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "gui.disk.quick_look"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(is_cloud)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PreviewLargeFile(p_preview.clone()));
                        })
                        .build(k)
                        .key("inspector-large-preview-btn"),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    Button::new(tr(lang, "gui.disk.select"))
                        .variant(if selected {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .disabled(protected)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleLargeFile(p_toggle.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "gui.disk.clean_single_file"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(protected)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestCleanSingleLargeFile(p_clean.clone()),
                            );
                        })
                        .build(k)
                        .grow(1.0)
                        .key("inspector-large-clean-btn"),
                ),
        )
}

fn render_disk_basket_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let basket = &state.collector_basket;
    let items = basket.items();
    if items.is_empty() {
        return col()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(empty_state(
                theme,
                "inspector-basket-empty",
                tr(lang, "gui.detail.collector_basket_empty"),
                tr(lang, "space_lens.basket_empty_hint"),
            ))
            .child(
                Button::new(tr(lang, "space_lens.basket_browse_lens"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetDiskSubView(crate::state::DiskSubView::SpaceLens),
                        );
                    })
                    .build(k)
                    .key("inspector-basket-goto-lens-btn"),
            );
    }

    let mut list = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .center_y()
            .justify_between()
            .child(neutral_badge(theme, format!("{} item(s)", items.len())))
            .child(
                text(format_bytes(basket.total_bytes()))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
            ),
    );

    for item in items.iter().take(12) {
        let rm_path = item.path.clone();
        let err_note = state
            .basket_item_outcomes
            .get(&item.path)
            .and_then(|o| o.error.as_deref());
        let mut item_col = col().w_full().min_w(0.0).gap(2.0).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(item.path.display().to_string())
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(format_bytes(item.size_bytes))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveFromCollectorBasket(rm_path.clone()));
                        })
                        .build(k),
                ),
        );
        if let Some(err) = err_note {
            item_col = item_col.child(
                text(err)
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap()
                    .w_full(),
            );
        }
        list = list.child(item_col);
    }
    if items.len() > 12 {
        list = list.child(
            text(tr_args(
                lang,
                "gui.detail.more_in_collector_basket",
                &[&(items.len() - 12).to_string()],
            ))
            .font(k.ty.small)
            .color(k.c.text_muted),
        );
    }

    list.child(h_divider(theme))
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
                .gap(6.0)
                .child(
                    Button::new(tr(lang, "space_lens.basket_clear"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ClearCollectorBasket);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "space_lens.basket_review_clean"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
                        })
                        .build(k)
                        .grow(1.0),
                ),
        )
}

fn render_optimize_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(opt) = state.selected_optimization() else {
        return empty_state(
            theme,
            "inspector-opt-empty",
            tr(lang, "gui.detail.no_rule_selected"),
            tr(lang, "gui.detail.select_an_optimization_rule_to"),
        );
    };

    let mut content = col()
        .key("opt-detail")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(&opt.title)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .child(neutral_badge(
                    theme,
                    format_optimization_category(opt.category),
                ))
                .child(neutral_badge(theme, format_optimization_risk(opt.risk)))
                .child(neutral_badge(
                    theme,
                    if opt.reversible {
                        tr_pick(lang, "Reversible", "Có thể hoàn tác")
                    } else {
                        tr(lang, "gui.detail.not_automatic")
                    },
                )),
        )
        .child(col().key("opt-detail-root-cause").child(kv_row(
            theme,
            tr_pick(lang, "Root Cause", "Nguyên nhân gốc"),
            &opt.summary.root_cause,
            false,
        )))
        .child(col().key("opt-detail-evidence").child(kv_row(
            theme,
            tr(lang, "opt.evidence"),
            opt.summary.evidence.join("\n"),
            true,
        )))
        .child(col().key("opt-detail-why").child(kv_row(
            theme,
            tr(lang, "gui.detail.why"),
            &opt.summary.why_it_matters,
            false,
        )))
        .child(col().key("opt-detail-outcome").child(kv_row(
            theme,
            tr(lang, "radar.col_outcome"),
            &opt.summary.expected_outcome,
            false,
        )))
        .child(col().key("opt-detail-rollback").child(kv_row(
            theme,
            tr(lang, "gui.detail.rollback"),
            opt.summary.rollback_note.as_deref().unwrap_or("—"),
            false,
        )))
        .child(h_divider(theme));

    match &opt.action {
        OptimizationAction::Advisory {
            manual_steps,
            docs_hint,
        } => {
            let mut adv_col = col()
                .key("opt-detail-advisory")
                .w_full()
                .min_w(0.0)
                .gap(6.0);
            if let Some(hint) = docs_hint {
                adv_col =
                    adv_col.child(kv_row(theme, tr(lang, "gui.detail.docs_hint"), hint, false));
            }
            let steps = manual_steps.join("\n");
            adv_col = adv_col.child(copyable_command_box_localized(
                theme,
                lang,
                "opt-advisory-steps",
                &steps,
                tr(lang, "gui.detail.advisory_steps_copied"),
                dispatch,
            ));
            content = content.child(adv_col);
        }
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            let cmd_str = if let Some(plan) = requires_elevation {
                format_elevation_plan_command(plan)
            } else {
                format!("{program} {}", args.join(" "))
            };
            let id_dry = opt.id.clone();
            let id_apply = opt.id.clone();
            content = content.child(copyable_command_box_localized(
                theme,
                lang,
                "opt-command-box",
                &cmd_str,
                tr(lang, "gui.detail.optimization_command_copied"),
                dispatch,
            ));
            let is_btrfs_meta = opt.id == "opt.storage.btrfs_metadata_balance"
                || opt.id.starts_with("opt.storage.btrfs_metadata_balance:");
            let is_btrfs_health = opt.id == "opt.storage.btrfs_health"
                || opt.id.starts_with("opt.storage.btrfs_health:");
            let is_btrfs_resize = opt.id == "opt.storage.btrfs_resize_max"
                || opt.id.starts_with("opt.storage.btrfs_resize_max:");
            if is_btrfs_meta
                || is_btrfs_health
                || is_btrfs_resize
                || opt.id == "opt.system.paccache_keep1"
                || opt.id == "opt.system.paccache_uninstalled"
            {
                let (callout_id, title, explain_key, (fg, bg, border)) = if is_btrfs_meta {
                    (
                        "opt-btrfs-balance-explain",
                        tr(lang, "gui.detail.safe_light_btrfs_metadata_balance"),
                        "opt.btrfs_metadata_balance.explain",
                        (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
                    )
                } else if is_btrfs_health {
                    (
                        "opt-btrfs-health-explain",
                        tr(lang, "gui.detail.heavy_i_o_filtered_btrfs"),
                        "opt.btrfs_health.explain",
                        (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
                    )
                } else if is_btrfs_resize {
                    (
                        "opt-btrfs-resize-explain",
                        tr(lang, "gui.detail.online_btrfs_resize_max_optional"),
                        "opt.btrfs_resize_max.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )
                } else {
                    (
                        "opt-paccache-explain",
                        tr(lang, "gui.detail.safe_pacman_cache_pruning"),
                        "opt.paccache.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )
                };
                content = content.child(crate::components::inspector::callout_banner(
                    theme,
                    callout_id,
                    title,
                    tr(lang, explain_key),
                    fg,
                    bg,
                    border,
                    Vec::new(),
                ));
            }

            if state
                .pending_opt_confirm
                .as_ref()
                .is_some_and(|p| p.id == opt.id)
            {
                let mut confirm_box = col()
                    .key("opt-confirm-box")
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(8.0)
                    .radius(k.radius.sm)
                    .fill(k.c.warning.bg)
                    .border(1.0, k.c.warning.border)
                    .child(
                        text(tr(lang, "gui.opt.confirm_command_hint"))
                            .font(k.ty.small_medium)
                            .color(k.c.warning.fg)
                            .wrap(),
                    );
                if let Some((badge_level, badge_text)) =
                    state.optimization_confirm_elevation_badge(opt)
                {
                    let (fg, bg, border) = match badge_level {
                        GuiToastLevel::Success => {
                            (k.c.success.fg, k.c.success.bg, k.c.success.border)
                        }
                        GuiToastLevel::Info => (k.c.info.fg, k.c.info.bg, k.c.info.border),
                        _ => (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
                    };
                    let label = if badge_level == GuiToastLevel::Success {
                        format!("✓ {badge_text}")
                    } else {
                        badge_text.to_string()
                    };
                    confirm_box = confirm_box.child(
                        row()
                            .key("opt-confirm-elevation-badge")
                            .w_full()
                            .min_w(0.0)
                            .padding(6.0)
                            .radius(k.radius.xs)
                            .fill(bg)
                            .border(1.0, border)
                            .child(text(label).font(k.ty.small).color(fg).wrap().w_full()),
                    );
                }
                content = content.child(
                    confirm_box.child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .child(
                                Button::new(tr(lang, "gui.opt.confirm_apply"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::ConfirmPendingOptimization);
                                    })
                                    .build(k)
                                    .key("opt-confirm-apply"),
                            )
                            .child(
                                Button::new(tr(lang, "modal.btn_cancel"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::CancelPendingOptimization);
                                    })
                                    .build(k)
                                    .key("opt-confirm-cancel"),
                            ),
                    ),
                );
            } else {
                content = content.child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .child(
                            Button::new(tr(lang, "gui.opt.dry_run"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DryRunOptimization(id_dry.clone()));
                                })
                                .build(k)
                                .key("opt-dry-run-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "gui.opt.apply_short"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RequestApplyOptimization(id_apply.clone()),
                                    );
                                })
                                .build(k)
                                .key("opt-apply-btn"),
                        ),
                );
            }
        }
    }

    content
}

fn dev_clean_method_desc(item: &CleanItem, lang: Language) -> String {
    match &item.method {
        CleanMethod::CliCommand { program, args } => {
            if args.is_empty() {
                format!("$ {program}")
            } else {
                format!("$ {program} {}", args.join(" "))
            }
        }
        CleanMethod::SqliteVacuum => "SQLite VACUUM".to_string(),
        CleanMethod::SqliteDomainPrune { .. } => "SQLite Domain Prune".to_string(),
        CleanMethod::CloudDehydrate => "Cloud Dehydrate".to_string(),
        CleanMethod::NativeRecycleBin => "Native Recycle Bin".to_string(),
        CleanMethod::FileDelete => tr(lang, "gui.detail.move_to_trash_delete").to_string(),
    }
}

fn render_dev_subview_empty<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    rescan_action: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    col()
        .key("dev-inspector-empty")
        .w_full()
        .gap(10.0)
        .child(empty_state(
            theme,
            "dev-inspector-empty-state",
            tr(lang, "dev.inspector.empty_title"),
            tr(lang, "dev.inspector.empty_desc"),
        ))
        .child(
            Button::new(tr(lang, "dev.scan"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, rescan_action.clone());
                })
                .build(k)
                .w_full()
                .key("dev-inspector-scan-btn"),
        )
}

fn render_dev_caches_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    // 1. Subview-specific rich inspection when the user is on AI Models, Agent Storage,
    //    Git Hygiene, or Dev Infra tabs (or selected one of those IDs).
    match state.dev_caches_subview {
        DevCachesSubView::AiModels => {
            if let Some(inv) = &state.ai_models {
                let target_id = state.selected_dev_item_id.as_deref();
                let sorted_orphans = state.sorted_ai_orphan_blobs();
                let sorted_models = state.sorted_ai_models();
                let model_opt = target_id
                    .and_then(|id| {
                        inv.models.iter().chain(inv.orphan_blobs.iter()).find(|m| {
                            m.id == id || m.path.to_string_lossy() == id || m.model_name == id
                        })
                    })
                    .or_else(|| sorted_orphans.first().copied())
                    .or_else(|| sorted_models.first().copied());
                if let Some(m) = model_opt {
                    let eco_color = theme.ecosystem_color_by_key("ai");
                    let path = m.path.clone();
                    let copy_path = path.clone();
                    let reveal_path = path.clone();
                    return col()
                        .key("dev-inspector-ai-model")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(&m.model_name)
                                                .font(theme.ty_section)
                                                .color(k.c.text_base)
                                                .wrap(),
                                        )
                                        .child(status_pill(
                                            theme,
                                            m.runtime.display_name(),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.reclaimable"),
                            format_bytes(m.size_bytes),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.safety_rationale"),
                            tr(lang, "dev.inspector.moderate_hint"),
                            false,
                        ))
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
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
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanAiModels, dispatch);
        }
        DevCachesSubView::AgentStorage => {
            if let Some(rep) = &state.agent_storage {
                let target_id = state.selected_dev_item_id.as_deref();
                let sorted_entries = state.sorted_agent_storage_entries();
                let entry_opt = target_id
                    .and_then(|id| rep.entries.iter().find(|e| e.id == id))
                    .or_else(|| {
                        sorted_entries
                            .iter()
                            .copied()
                            .find(|e| state.selected_agent_storage_ids.contains(&e.id))
                    })
                    .or_else(|| sorted_entries.first().copied());
                if let Some(entry) = entry_opt {
                    let eco_color = theme.ecosystem_color_by_key(&entry.agent_name);
                    let path = entry.path.clone();
                    let reveal_path = path.clone();
                    let copy_path = path.clone();
                    let entry_id_clean = entry.id.clone();
                    let entry_id = entry.id.clone();
                    let selected = state.selected_agent_storage_ids.contains(&entry.id);
                    return col()
                        .key("dev-inspector-agent-storage")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(&entry.agent_name)
                                                .font(theme.ty_section)
                                                .color(k.c.text_base),
                                        )
                                        .child(status_pill(
                                            theme,
                                            format_agent_storage_kind(entry.kind, lang),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.reclaimable"),
                            format_bytes(entry.size_bytes),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.staleness"),
                            format!(
                                "{} {}",
                                entry.age_days,
                                tr(lang, "dev.inspector.stale_days_suffix")
                            ),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.safety_rationale"),
                            &entry.safe_action_hint,
                            false,
                        ))
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "dev.inspector.clean_now"))
                                        .variant(ButtonVariant::Submit)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            if !s
                                                .gui()
                                                .selected_agent_storage_ids
                                                .contains(&entry_id_clean)
                                            {
                                                dispatch(
                                                    s,
                                                    tx,
                                                    GuiAction::ToggleAgentStorageEntry(
                                                        entry_id_clean.clone(),
                                                    ),
                                                );
                                            }
                                            dispatch(s, tx, GuiAction::RequestCleanAgentStorage);
                                        })
                                        .build(k)
                                        .key("dev-insp-agent-clean-btn"),
                                )
                                .child(
                                    Button::new(if selected {
                                        tr(lang, "gui.cleaner.clear_sel")
                                    } else {
                                        tr_pick(lang, "Select", "Chọn")
                                    })
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ToggleAgentStorageEntry(entry_id.clone()),
                                        );
                                    })
                                    .build(k)
                                    .key("dev-insp-agent-toggle-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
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
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanAgentStorage, dispatch);
        }
        DevCachesSubView::GitHygiene => {
            if let Some(rep) = &state.git_hygiene {
                let sorted_wts = state.sorted_git_worktrees();
                let sorted_repos = state.sorted_git_repos();
                let inspected_repo = state
                    .selected_git_repo_inspect
                    .as_ref()
                    .and_then(|path| rep.repos.iter().find(|r| &r.repo_root == path))
                    .or_else(|| {
                        if state.selected_dev_item_id.is_none() && sorted_wts.is_empty() {
                            sorted_repos.first().copied()
                        } else {
                            None
                        }
                    });
                if let Some(repo) = inspected_repo {
                    let eco_color = theme.ecosystem_color_by_key("git");
                    let repo_path = repo.repo_root.clone();
                    let reveal_path = repo_path.clone();
                    let copy_path = repo_path.clone();
                    let opt_path = repo_path.clone();
                    let dry_path = repo_path.clone();
                    let current_preset = state.git_repo_preset(&repo_path);
                    let safe_opt = repo.is_safe_to_optimize();

                    let mut insp = col()
                        .key("dev-inspector-git-repo")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(tr(lang, "git_hygiene.repo.inspector_title"))
                                                .font(theme.ty_section)
                                                .color(k.c.text_base)
                                                .wrap(),
                                        )
                                        .child(status_pill(
                                            theme,
                                            repo.branch.as_deref().unwrap_or("HEAD"),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            repo_path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            ".git",
                            format_bytes(repo.git_dir_bytes),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.repo.objects_packs"),
                            tr_fmt(
                                lang,
                                "git_hygiene.repo.objects_packs_val",
                                &[
                                    ("objects", &format_bytes(repo.objects_bytes)),
                                    ("packs", &format_bytes(repo.pack_bytes)),
                                    ("count", &repo.pack_count.to_string()),
                                ],
                            ),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.repo.loose_garbage"),
                            format!(
                                "{} / {}",
                                repo.loose_objects_estimate,
                                format_bytes(repo.garbage_bytes)
                            ),
                            true,
                        ));
                    if repo.lfs_bytes > 0 {
                        insp = insp.child(kv_row(
                            theme,
                            "Git LFS",
                            format_bytes(repo.lfs_bytes),
                            true,
                        ));
                    }
                    insp = insp.child(kv_row(
                        theme,
                        tr(lang, "git_hygiene.repo.commit_graph"),
                        tr(
                            lang,
                            if repo.has_commit_graph {
                                "git_hygiene.repo.present"
                            } else {
                                "git_hygiene.repo.missing"
                            },
                        ),
                        false,
                    ));
                    if !repo.recommendations.is_empty() {
                        insp = insp.child(
                            text(tr(lang, "git_hygiene.repo.recommendations"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        );
                        for rec in &repo.recommendations {
                            insp = insp.child(
                                text(format!("• {rec}"))
                                    .font(k.ty.small)
                                    .color(k.c.text_base)
                                    .wrap(),
                            );
                        }
                    }

                    let mut preset_row = row().w_full().gap(6.0).flex_wrap();
                    for (preset, slug, key) in [
                        (
                            GitRepoOptimizePreset::StandardSafe,
                            "standard",
                            "git_hygiene.repo.preset.standard",
                        ),
                        (
                            GitRepoOptimizePreset::DeepRepack,
                            "deep",
                            "git_hygiene.repo.preset.deep",
                        ),
                        (
                            GitRepoOptimizePreset::LfsPrune,
                            "lfs",
                            "git_hygiene.repo.preset.lfs",
                        ),
                    ] {
                        let p_path = repo_path.clone();
                        let active = current_preset == preset;
                        preset_row = preset_row.child(
                            Button::new(tr(lang, key))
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
                                        GuiAction::SetGitRepoOptimizePreset {
                                            repo_root: p_path.clone(),
                                            preset,
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("dev-insp-repo-preset-{slug}")),
                        );
                    }

                    return insp
                        .child(
                            text(tr(lang, "git_hygiene.repo.preset_label"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(preset_row)
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "git_hygiene.repo.confirm_dry_run_btn"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .disabled(!safe_opt)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RequestOptimizeGitRepos {
                                                    repo_roots: Some(vec![dry_path.clone()]),
                                                    dry_run: true,
                                                },
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-repo-dryrun-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "git_hygiene.repo.optimize_btn"))
                                        .variant(ButtonVariant::Submit)
                                        .control_size(ControlSize::Small)
                                        .disabled(!safe_opt)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RequestOptimizeGitRepos {
                                                    repo_roots: Some(vec![opt_path.clone()]),
                                                    dry_run: false,
                                                },
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-repo-optimize-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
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
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }

                let target_id = state.selected_dev_item_id.as_deref();
                let wt_opt = target_id
                    .and_then(|id| rep.worktrees.iter().find(|w| w.clean_item_id() == id))
                    .or_else(|| {
                        sorted_wts
                            .iter()
                            .copied()
                            .find(|w| state.selected_worktree_ids.contains(&w.clean_item_id()))
                    })
                    .or_else(|| sorted_wts.first().copied());
                if let Some(wt) = wt_opt {
                    let eco_color = theme.ecosystem_color_by_key("git");
                    let wt_id = wt.clean_item_id();
                    let wt_id_toggle = wt_id.clone();
                    let wt_id_remove = wt_id.clone();
                    let is_removable = wt.is_removable();
                    let is_selected = is_removable && state.selected_worktree_ids.contains(&wt_id);
                    let path = wt.worktree_path.clone();
                    let reveal_path = path.clone();
                    let copy_path = path.clone();
                    let mut insp = col()
                        .key("dev-inspector-git-worktree")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(&wt.worktree_name)
                                                .font(theme.ty_section)
                                                .color(k.c.text_base)
                                                .wrap(),
                                        )
                                        .child(status_pill(
                                            theme,
                                            wt.branch.as_deref().unwrap_or_else(|| {
                                                tr(lang, "gui.detail.detached_head")
                                            }),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.reclaimable"),
                            format_bytes(wt.size_bytes),
                            true,
                        ));
                    if wt.dirty_count > 0 || wt.untracked_count > 0 || wt.ahead_count > 0 {
                        insp = insp.child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.wt.git_status"),
                            tr_fmt(
                                lang,
                                "git_hygiene.wt.git_status_val",
                                &[
                                    ("dirty", &wt.dirty_count.to_string()),
                                    ("untracked", &wt.untracked_count.to_string()),
                                    ("ahead", &wt.ahead_count.to_string()),
                                ],
                            ),
                            true,
                        ));
                    }
                    if wt.has_active_lock || !wt.active_git_pids.is_empty() {
                        insp = insp.child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.wt.lock_active"),
                            tr_fmt(
                                lang,
                                "git_hygiene.wt.lock_active_val",
                                &[
                                    (
                                        "locked",
                                        tr(
                                            lang,
                                            if wt.has_active_lock {
                                                "doctor.yes"
                                            } else {
                                                "doctor.no"
                                            },
                                        ),
                                    ),
                                    ("pids", &format!("{:?}", wt.active_git_pids)),
                                ],
                            ),
                            true,
                        ));
                    }
                    return insp
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.safety_rationale"),
                            if wt.is_orphaned || wt.is_prunable || wt.is_stale_agent_worktree {
                                tr(lang, "dev.inspector.safe_hint")
                            } else {
                                tr(lang, "dev.inspector.caution_hint")
                            },
                            false,
                        ))
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "git_hygiene.remove_worktree_btn"))
                                        .variant(if wt.is_dirty {
                                            ButtonVariant::Danger
                                        } else {
                                            ButtonVariant::Submit
                                        })
                                        .control_size(ControlSize::Small)
                                        .disabled(!is_removable)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RequestCleanSingleWorktree(
                                                    wt_id_remove.clone(),
                                                ),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-wt-remove-btn"),
                                )
                                .child(
                                    Button::new(tr(
                                        lang,
                                        if is_selected {
                                            "git_hygiene.deselect_all"
                                        } else {
                                            "dev.group.select"
                                        },
                                    ))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .disabled(!is_removable)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ToggleWorktreeSelection(
                                                wt_id_toggle.clone(),
                                            ),
                                        );
                                    })
                                    .build(k)
                                    .key("dev-insp-wt-toggle-sel-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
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
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanGitHygiene, dispatch);
        }
        DevCachesSubView::DevInfra => {
            if let Some(infra) = &state.dev_infra {
                let eco_color = theme.ecosystem_color_by_key("docker");
                return col()
                    .key("dev-inspector-dev-infra")
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                el().size(4.0, 24.0)
                                    .radius(2.0)
                                    .fill(eco_color)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(tr(lang, "dev_infra.mobile_sdk"))
                                    .font(theme.ty_section)
                                    .color(k.c.text_base),
                            ),
                    )
                    .child(kv_row(
                        theme,
                        "Xcode",
                        format_bytes(infra.xcode.reclaimable_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        "Android / Gradle",
                        format_bytes(infra.android_gradle.total_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "dev_infra.toolchains"),
                        format_bytes(infra.toolchains.total_dedup_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "dev.inspector.safety_rationale"),
                        tr(lang, "dev.inspector.moderate_hint"),
                        false,
                    ));
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanDevInfra, dispatch);
        }
        DevCachesSubView::DevCaches => {}
    }

    // 2. Primary Dev Cache CleanItem inspector (Toolchain caches & $HOME Project artifacts)
    let Some(item) = state.selected_dev_cache_item() else {
        return col()
            .key("dev-inspector-empty")
            .w_full()
            .gap(10.0)
            .child(empty_state(
                theme,
                "dev-inspector-empty-state",
                tr(lang, "dev.inspector.empty_title"),
                tr(lang, "dev.inspector.empty_desc"),
            ))
            .child(
                Button::new(tr(lang, "dev.scan"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanDevCaches);
                    })
                    .build(k)
                    .w_full()
                    .key("dev-inspector-scan-btn"),
            );
    };

    let eco = classify_dev_ecosystem(item);
    let eco_label = tr(lang, eco.i18n_key());
    let eco_color = theme.ecosystem_color_by_key(&item.cleaner_id);
    let selected = state.is_item_selected(&item.id);
    let item_id = item.id.clone();
    let item_id_clean = item.id.clone();
    let item_path = item.path.clone();
    let reveal_path = item.path.clone();
    let copy_path = item.path.clone();
    let exclude_pattern = item.path.display().to_string();
    let staleness = match item.activity.as_ref() {
        Some(ProjectActivityStatus::Stale { idle_days }) => format!(
            "{} • {idle_days}{}",
            format_activity(item.activity.as_ref()),
            tr(lang, "dev.inspector.stale_days_suffix")
        ),
        Some(ProjectActivityStatus::Recent { idle_days }) => {
            format!("{} • {idle_days}d", format_activity(item.activity.as_ref()))
        }
        Some(ProjectActivityStatus::Active { pids }) => {
            format!("Active ({} PID)", pids.len())
        }
        None => format_activity(None).to_string(),
    };
    let safety_hint = match item.risk {
        RiskLevel::Safe => tr(lang, "dev.inspector.safe_hint"),
        RiskLevel::Moderate => tr(lang, "dev.inspector.moderate_hint"),
        RiskLevel::Caution => tr(lang, "dev.inspector.caution_hint"),
    };

    let mut out = col()
        .key("dev-inspector-card")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    el().key("dev-inspector-eco-accent")
                        .size(4.0, 32.0)
                        .radius(2.0)
                        .fill(eco_color)
                        .a11y_hidden(),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            text(&item.label)
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .wrap(),
                        )
                        .child(
                            row()
                                .gap(6.0)
                                .flex_wrap()
                                .center_y()
                                .child(status_pill(
                                    theme,
                                    eco_label,
                                    eco_color,
                                    k.c.layer_02,
                                    eco_color,
                                ))
                                .child(risk_badge(theme, item.risk)),
                        ),
                ),
        )
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.path"),
            item_path.display().to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.reclaimable"),
            format_bytes(item.size_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.files"),
            item.file_count.to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.staleness"),
            staleness,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.method"),
            dev_clean_method_desc(item, lang),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.category"),
            format_cleaner_category(item.category),
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.safety_rationale"),
            item.notes.as_deref().unwrap_or(safety_hint),
            false,
        ));

    if !item.active_pids.is_empty() {
        let pids = item
            .active_pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        out = out.child(status_pill(
            theme,
            tr_fmt(
                lang,
                "gui.detail.locked_by_active_pid_s",
                &[("pids", &pids)],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }

    if let CleanMethod::CliCommand { program, args } = &item.method {
        let cmd = if args.is_empty() {
            program.clone()
        } else {
            format!("{program} {}", args.join(" "))
        };
        out = out.child(copyable_command_box_localized(
            theme,
            lang,
            "dev-inspector-cli-cmd",
            &cmd,
            tr(lang, "gui.detail.command_copied"),
            dispatch,
        ));
    }

    if let Some(plan) = &item.requires_elevation {
        out = out
            .child(kv_row(
                theme,
                tr(lang, "gui.detail.elevation"),
                &plan.description,
                false,
            ))
            .child(copyable_command_box_localized(
                theme,
                lang,
                "dev-inspector-elev-cmd",
                &format_elevation_plan_command(plan),
                tr(lang, "gui.detail.elevated_command_copied"),
                dispatch,
            ));
    }

    out.child(h_divider(theme)).child(
        row()
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .child(
                Button::new(tr(lang, "dev.inspector.clean_now"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        if !s.gui().is_item_selected(&item_id_clean) {
                            dispatch(s, tx, GuiAction::ToggleCleanItem(item_id_clean.clone()));
                        }
                        dispatch(s, tx, GuiAction::RequestCleanDevCaches);
                    })
                    .build(k)
                    .key("dev-inspector-clean-btn"),
            )
            .child(
                Button::new(if selected {
                    tr(lang, "gui.cleaner.clear_sel")
                } else {
                    tr_pick(lang, "Select", "Chọn")
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleCleanItem(item_id.clone()));
                })
                .build(k)
                .key("dev-inspector-select-btn"),
            )
            .child(
                Button::new(tr(lang, "dev.inspector.reveal"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RevealPath(reveal_path.clone()));
                    })
                    .build(k)
                    .key("dev-inspector-reveal-btn"),
            )
            .child(
                Button::new(tr(lang, "dev.inspector.copy_path"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyPathToClipboard(copy_path.clone()));
                    })
                    .build(k)
                    .key("dev-inspector-copy-btn"),
            )
            .child(
                Button::new(tr(lang, "dev.inspector.exclude"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::AddExcludePattern(exclude_pattern.clone()));
                    })
                    .build(k)
                    .key("dev-inspector-exclude-btn"),
            ),
    )
}

fn recoverability_score_pct(rec: Recoverability) -> u8 {
    match rec {
        Recoverability::High => 96,
        Recoverability::Partial { intact_pct } => intact_pct.clamp(1, 95),
        Recoverability::TrimSuspected => 15,
        Recoverability::Overwritten => 5,
        Recoverability::Unverified => 35,
    }
}

fn resolve_recovery_target(state: &GuiState) -> Option<RecoveryInspectorTarget> {
    if let Some(t) = state.selected_recovery_inspector_target.clone() {
        return Some(t);
    }
    let rec = &state.recovery;
    match rec.sub_tab {
        RecoverySubTab::TrashUndo => rec
            .selected_trash_ids
            .iter()
            .next()
            .cloned()
            .or_else(|| rec.trash_items.first().map(|t| t.id.clone()))
            .map(RecoveryInspectorTarget::TrashItem)
            .or_else(|| {
                rec.vault_entries
                    .first()
                    .map(|v| RecoveryInspectorTarget::VaultEntry(v.id.clone()))
            }),
        RecoverySubTab::Vault => rec
            .vault_entries
            .first()
            .map(|v| RecoveryInspectorTarget::VaultEntry(v.id.clone())),
        RecoverySubTab::Snapshots => rec
            .selected_snapshot_id
            .clone()
            .or_else(|| rec.snapshots.first().map(|s| s.id.clone()))
            .map(RecoveryInspectorTarget::Snapshot),
        RecoverySubTab::DeepScan | RecoverySubTab::Imaging => rec
            .focused_candidate_id
            .or_else(|| rec.candidates.first().map(|c| c.id))
            .map(RecoveryInspectorTarget::DeepScanCandidate),
        RecoverySubTab::QuarantineVault => state
            .quarantine_entries
            .first()
            .map(|q| RecoveryInspectorTarget::QuarantineEntry(q.id.clone())),
    }
}

fn render_recovery_dest_notice(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dest_path: Option<&std::path::Path>,
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    if let Some(dest) = dest_path {
        let matched_check = rec
            .dest_check
            .as_ref()
            .filter(|(_, checked_dest, _)| checked_dest == dest)
            .or_else(|| {
                rec.trash_dest_check
                    .as_ref()
                    .filter(|(_, checked_dest, _)| checked_dest == dest)
            });
        if let Some((_src, _checked_dest, check)) = matched_check {
            return match check {
                DestinationCheck::Separate => status_pill(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "recovery.inspector.safe_dest_ok"),
                        dest.display()
                    ),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ),
                DestinationCheck::SameDrive { reason } | DestinationCheck::Unknown { reason } => {
                    status_pill(
                        theme,
                        format!(
                            "{} ({reason})",
                            tr(lang, "recovery.inspector.safe_dest_warn")
                        ),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    )
                }
            };
        }
        return kv_row(
            theme,
            tr(lang, "recovery.inspector.safe_dest"),
            dest.display().to_string(),
            true,
        );
    }

    status_pill(
        theme,
        tr(lang, "recovery.inspector.safe_dest_missing"),
        k.c.warning.fg,
        k.c.warning.bg,
        k.c.warning.border,
    )
}

fn render_recovery_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let Some(target) = resolve_recovery_target(state) else {
        return col()
            .key("recovery-inspector-empty")
            .w_full()
            .gap(10.0)
            .child(empty_state(
                theme,
                "recovery-inspector-empty-state",
                tr(lang, "recovery.inspector.empty_title"),
                tr(lang, "recovery.inspector.empty_desc"),
            ))
            .child(
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshActiveSection);
                    })
                    .build(k)
                    .w_full()
                    .key("recovery-inspector-refresh-btn"),
            );
    };

    match target {
        RecoveryInspectorTarget::DeepScanCandidate(cid) => {
            if let Some(cand) = rec
                .candidate_index
                .get(&cid)
                .and_then(|&i| rec.candidates.get(i))
                .or_else(|| rec.candidates.iter().find(|c| c.id == cid))
            {
                let score_pct = recoverability_score_pct(cand.recoverability);
                let (badge_fg, badge_bg, badge_border) = if score_pct >= 80 {
                    (k.c.success.fg, k.c.success.bg, k.c.success.border)
                } else if score_pct >= 40 {
                    (k.c.warning.fg, k.c.warning.bg, k.c.warning.border)
                } else {
                    (k.c.danger.fg, k.c.danger.bg, k.c.danger.border)
                };
                let title = cand
                    .original_name
                    .clone()
                    .unwrap_or_else(|| format!("carved_{}.{}", cand.id, cand.extension));

                let mut out = col()
                    .key("recovery-inspector-candidate")
                    .w_full()
                    .min_w(0.0)
                    .gap(10.0)
                    .child(
                        text(title)
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .wrap(),
                    )
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .center_y()
                            .child(status_pill(
                                theme,
                                format!(
                                    "{}: {score_pct}% ({})",
                                    tr(lang, "recovery.inspector.score"),
                                    format_recoverability(cand.recoverability, lang)
                                ),
                                badge_fg,
                                badge_bg,
                                badge_border,
                            ))
                            .child(neutral_badge(
                                theme,
                                format_validation_level(cand.validation, lang),
                            )),
                    )
                    .child(
                        Progress::new(Some(f32::from(score_pct) / 100.0))
                            .label(tr(lang, "recovery.inspector.score"))
                            .show_value()
                            .build(k)
                            .key("recovery-inspector-score-bar"),
                    )
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.kind"),
                        &cand.kind,
                        false,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "cleaner.size"),
                        format_bytes(cand.size_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.offset_extents"),
                        tr_args(
                            lang,
                            "gui.detail.0x_extent_s",
                            &[
                                &format!("{:x}", cand.offset),
                                &cand.extents.len().to_string(),
                            ],
                        ),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.virtual_path"),
                        cand.virtual_path.as_deref().unwrap_or("—"),
                        true,
                    ));

                if cand.validation == ValidationLevel::Unverified
                    || cand.recoverability == Recoverability::Unverified
                {
                    out = out.child(
                        status_pill(
                            theme,
                            tr(lang, "recovery.warn.unverified_file"),
                            k.c.warning.fg,
                            k.c.warning.bg,
                            k.c.warning.border,
                        )
                        .key("recovery-warn-unverified"),
                    );
                }

                // Real Thumbnail / Text Snippet / Hex Dump Preview
                if let Some(prev) = &rec.preview
                    && prev.candidate_id == cid
                {
                    let mut prev_box = col()
                        .key("recovery-inspector-preview-box")
                        .w_full()
                        .padding(8.0)
                        .gap(6.0)
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted)
                        .child(
                            text(tr(lang, "recovery.inspector.preview"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted),
                        );
                    match prev.kind {
                        PreviewKind::ImageThumbnailPng => {
                            if let Some((px_id, px)) = &state.widgets.recovery_preview_pixels
                                && *px_id == cid
                            {
                                prev_box = prev_box.child(
                                    el().key("recovery-inspector-preview-image")
                                        .w(240.0)
                                        .h(160.0)
                                        .radius(k.radius.xs)
                                        .pixels_fit(px, SurfaceFit::Fit),
                                );
                            }
                            prev_box = prev_box.child(
                                text(format!(
                                    "PNG Thumbnail {}×{} ({} bytes)",
                                    prev.width.unwrap_or(0),
                                    prev.height.unwrap_or(0),
                                    prev.data.len()
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            );
                        }
                        PreviewKind::TextSnippet | PreviewKind::HexDump => {
                            prev_box = prev_box.child(
                                text(prev.text.as_deref().unwrap_or(""))
                                    .key("recovery-inspector-preview-text")
                                    .font(k.ty.mono)
                                    .color(k.c.text_base)
                                    .wrap(),
                            );
                        }
                        PreviewKind::Unsupported => {
                            prev_box =
                                prev_box.child(
                                    text(prev.note.as_deref().unwrap_or_else(|| {
                                        tr(lang, "gui.detail.preview_unavailable")
                                    }))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted),
                                );
                        }
                    }
                    out = out.child(prev_box);
                }

                let has_valid_dest = match rec.current_export_dest_check() {
                    Some(DestinationCheck::Separate) => true,
                    Some(DestinationCheck::Unknown { .. }) => rec.allow_unknown_destination,
                    _ => false,
                };
                out = out
                    .child(render_recovery_dest_notice(
                        state,
                        theme,
                        lang,
                        rec.export_dest_dir.as_deref(),
                    ))
                    .child(h_divider(theme))
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .child(
                                Button::new(tr(lang, "recovery.inspector.restore_selected"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .disabled(
                                        rec.exporting
                                            || rec.active_session_id.is_none()
                                            || !has_valid_dest,
                                    )
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        if !s.gui().recovery.selected_candidate_ids.contains(&cid) {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::ToggleRecoveryCandidate(cid),
                                            );
                                        }
                                        dispatch(s, tx, GuiAction::RequestExportRecoveryCandidates);
                                    })
                                    .build(k)
                                    .key("recovery-inspector-export-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "recovery.inspector.preview_btn"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::FocusRecoveryCandidate(cid));
                                    })
                                    .build(k)
                                    .key("recovery-inspector-load-preview-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "recovery.inspector.choose_dest"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::PickFolder(
                                                FolderPickTarget::RecoveryExportDest,
                                            ),
                                        );
                                    })
                                    .build(k)
                                    .key("recovery-inspector-choose-dest-btn"),
                            ),
                    );
                return out;
            }
        }
        RecoveryInspectorTarget::TrashItem(id) => {
            if let Some(item) = rec.trash_items.iter().find(|t| t.id == id) {
                let trash_path = item.trash_path.clone();
                let copy_path = item
                    .original_path
                    .clone()
                    .unwrap_or_else(|| item.trash_path.clone());
                let item_id = item.id.clone();
                let selected = rec.selected_trash_ids.contains(&item.id);
                let deleted_str = item
                    .deleted_at
                    .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "—".to_string());
                return col()
                    .key("recovery-inspector-trash")
                    .w_full()
                    .min_w(0.0)
                    .gap(10.0)
                    .child(
                        text(&item.name)
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .wrap(),
                    )
                    .child(status_pill(
                        theme,
                        format!("{}: 100% (OS Trash)", tr(lang, "recovery.inspector.score")),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ))
                    .child(
                        Progress::new(Some(1.0))
                            .label(tr(lang, "recovery.inspector.score"))
                            .show_value()
                            .build(k)
                            .key("recovery-inspector-score-bar"),
                    )
                    .child(kv_row(
                        theme,
                        tr(lang, "recovery.trash.col.original_path"),
                        item.original_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "—".to_string()),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.trash_path"),
                        trash_path.display().to_string(),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "cleaner.size"),
                        format_bytes(item.size_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.disk.outcome.deleted"),
                        deleted_str,
                        true,
                    ))
                    .child(render_recovery_dest_notice(
                        state,
                        theme,
                        lang,
                        rec.trash_restore_dest.as_deref(),
                    ))
                    .child(h_divider(theme))
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .child(
                                Button::new(tr(lang, "recovery.inspector.restore_selected"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        if !selected {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::ToggleTrashItem(item_id.clone()),
                                            );
                                        }
                                        dispatch(s, tx, GuiAction::RequestRestoreSelectedTrash);
                                    })
                                    .build(k)
                                    .key("recovery-inspector-restore-trash-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "recovery.inspector.choose_dest"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::PickFolder(
                                                FolderPickTarget::RecoveryTrashDest,
                                            ),
                                        );
                                    })
                                    .build(k)
                                    .key("recovery-inspector-choose-trash-dest-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "dev.inspector.reveal"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::RevealPath(trash_path.clone()));
                                    })
                                    .build(k)
                                    .key("recovery-inspector-reveal-btn"),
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
                                    .key("recovery-inspector-copy-btn"),
                            ),
                    );
            }
        }
        RecoveryInspectorTarget::VaultEntry(id) => {
            if let Some(entry) = rec.vault_entries.iter().find(|v| v.id == id) {
                let vault_path = std::path::PathBuf::from(&entry.vault_path);
                let orig_path = std::path::PathBuf::from(&entry.original_path);
                let entry_id = entry.id.clone();
                let short_hash: String = entry.blake3_hex.chars().take(16).collect();
                return col()
                    .key("recovery-inspector-vault")
                    .w_full()
                    .min_w(0.0)
                    .gap(10.0)
                    .child(
                        text(
                            orig_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&entry.original_path),
                        )
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap(),
                    )
                    .child(status_pill(
                        theme,
                        format!(
                            "{}: 100% • {}",
                            tr(lang, "recovery.inspector.score"),
                            tr(lang, "vault.title")
                        ),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ))
                    .child(
                        Progress::new(Some(1.0))
                            .label(tr(lang, "recovery.inspector.score"))
                            .show_value()
                            .build(k)
                            .key("recovery-inspector-score-bar"),
                    )
                    .child(kv_row(
                        theme,
                        tr(lang, "recovery.trash.col.original_path"),
                        &entry.original_path,
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.vault_path"),
                        &entry.vault_path,
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "cleaner.size"),
                        format_bytes(entry.size_bytes),
                        true,
                    ))
                    .child(kv_row(theme, "BLAKE3", short_hash, true))
                    .child(kv_row(
                        theme,
                        tr(lang, "privacy_domains.protected"),
                        entry.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                        true,
                    ))
                    .child(h_divider(theme))
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .child(
                                Button::new(tr(lang, "vault.restore"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::RequestRestoreVaultEntry {
                                                entry_id: entry_id.clone(),
                                                dest_override: s
                                                    .gui()
                                                    .recovery
                                                    .trash_restore_dest
                                                    .clone(),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key("recovery-inspector-vault-restore-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "dev.inspector.reveal"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::RevealPath(vault_path.clone()));
                                    })
                                    .build(k)
                                    .key("recovery-inspector-reveal-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "dev.inspector.copy_path"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::CopyPathToClipboard(orig_path.clone()),
                                        );
                                    })
                                    .build(k)
                                    .key("recovery-inspector-copy-btn"),
                            ),
                    );
            }
        }
        RecoveryInspectorTarget::Snapshot(id) => {
            if let Some(snap) = rec.snapshots.iter().find(|s| s.id == id) {
                let root_path = snap.root_path.clone();
                let created_str = snap
                    .created_at
                    .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "—".to_string());
                return col()
                    .key("recovery-inspector-snapshot")
                    .w_full()
                    .min_w(0.0)
                    .gap(10.0)
                    .child(
                        text(&snap.name)
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .wrap(),
                    )
                    .child(status_pill(
                        theme,
                        tr_args(
                            lang,
                            "gui.detail.read_only_snapshot",
                            &[format_snapshot_provider(snap.provider)],
                        ),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.volume"),
                        &snap.volume,
                        false,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.root"),
                        root_path.display().to_string(),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.created"),
                        created_str,
                        true,
                    ))
                    .child(render_recovery_dest_notice(
                        state,
                        theme,
                        lang,
                        rec.snapshot_restore_dest.as_deref(),
                    ))
                    .child(h_divider(theme))
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .child(
                                Button::new(tr(lang, "recovery.inspector.choose_dest"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::PickFolder(
                                                FolderPickTarget::RecoverySnapshotDest,
                                            ),
                                        );
                                    })
                                    .build(k)
                                    .key("recovery-inspector-choose-snap-dest-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "recovery.snapshots.restore_selected"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .disabled(
                                        rec.selected_snapshot_paths.is_empty()
                                            || rec.snapshot_restore_dest.is_none(),
                                    )
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::RequestRestoreSelectedSnapshot);
                                    })
                                    .build(k)
                                    .key("recovery-inspector-restore-snap-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "dev.inspector.copy_path"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::CopyPathToClipboard(root_path.clone()),
                                        );
                                    })
                                    .build(k)
                                    .key("recovery-inspector-copy-btn"),
                            ),
                    );
            }
        }
        RecoveryInspectorTarget::QuarantineEntry(id) => {
            if let Some(entry) = state.quarantine_entries.iter().find(|q| q.id == id) {
                return col()
                    .key("recovery-inspector-quarantine")
                    .w_full()
                    .gap(8.0)
                    .child(kv_row(theme, "ID", &entry.id, true))
                    .child(kv_row(
                        theme,
                        tr(lang, "cleaner.path"),
                        &entry.original_path,
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "quarantine.rule_label"),
                        &entry.rule_id,
                        false,
                    ))
                    .child(kv_row(theme, "BLAKE3", &entry.blake3_hex, true))
                    .child(kv_row(
                        theme,
                        tr(lang, "quarantine.aead_badge"),
                        &entry.cipher_suite,
                        true,
                    ));
            }
        }
    }

    empty_state(
        theme,
        "recovery-inspector-empty-state",
        tr(lang, "recovery.inspector.empty_title"),
        tr(lang, "recovery.inspector.empty_desc"),
    )
}
