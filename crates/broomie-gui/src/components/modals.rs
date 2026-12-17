//! Global overlay modals: ConfirmModal, ElevationModal, CommandPalette, BackgroundJobsDrawer,
//! and Linux in-window PopupMenu / FieldMenu fallbacks.

use broomie_core::cleaners::dev::docker::{
    classify_agent_sandbox_tag, clean_item_is_volume_prune, extract_docker_runtime_label,
    extract_unused_volumes_from_clean_items,
};
use broomie_core::cleaners::{GitRepoOptimizePreset, plan_git_repo_optimize_commands};
use broomie_core::platform::{OsKind, PrivilegeLevel};
use broomie_core::{
    BackgroundJobState, BlockingProcessKind, DeletionMode, Language, ThemeKind, UpdateChannel,
    UpdateStage,
};
use broomie_i18n::{format_number, tr, tr_fmt, tr_plural, tr_plural_fmt};
use rune::{
    El, FieldMenuRequest, PopupEntry, PopupMenuRequest, ScrollSpec, Tx, col, el, row, spacer, text,
};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Dialog, IconButton, IconButtonVariant, Keybind,
    Menu, MenuItem, Progress, RollingText, ScrollBar, ScrollBarStyle, SegmentedControl, TextInput,
    glyphs,
};

use crate::components::inspector::{
    callout_banner, copyable_command_box_localized, kv_row, neutral_badge, status_pill,
};
use crate::components::markdown::render_markdown_compact;
use crate::state::{
    CommandPaletteAction, CommandPaletteDeepLink, CommandPaletteEntry, CommandPaletteV12DeepLink,
    CommandPaletteV13DeepLink, GuiAction, GuiConfirmAction, GuiSection, GuiState, GuiToastLevel,
    PermissionId, PermissionStatus, TaskSlot, format_app_source_localized, format_bytes_localized,
    format_deletion_mode_localized, format_elapsed_secs_localized, format_elevation_plan_command,
    format_remnant_kind_localized, format_runtime_mode_badge_localized, now_epoch_ms,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Optional Linux in-window context/field menu hooks rendered into the overlay layer.
pub struct OverlayMenuState<'a, S: 'static> {
    pub popup_menu: Option<&'a PopupMenuRequest>,
    pub field_menu: Option<&'a FieldMenuRequest>,
    pub on_close_popup: fn(&mut S, Option<&str>, &mut Tx),
    pub on_close_field: fn(&mut S, Option<&str>, &mut Tx),
}

/// Renders all active global overlays into `layer`.
pub fn mount_global_overlays<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    menus: OverlayMenuState<'_, S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    mount_confirm_modal(state, theme, lang, reduced_motion, layer, dispatch);
    mount_running_apps_modal(state, theme, lang, layer, dispatch);
    mount_update_available_modal(state, theme, lang, layer, dispatch);
    mount_elevation_modal(state, theme, lang, layer, dispatch);
    mount_command_palette(state, theme, lang, layer, dispatch);
    mount_shortcuts_modal(state, theme, lang, layer, dispatch);
    mount_supported_agents_catalog_modal(state, theme, lang, layer, dispatch);
    mount_onboarding_modal(state, theme, lang, layer, dispatch);
    mount_jobs_drawer(state, theme, lang, layer, dispatch);

    if let Some(req) = menus.popup_menu {
        Menu::from_popup_menu("linux-popup-menu", req, menus.on_close_popup)
            .build(&theme.kit, layer);
    }
    if let Some(req) = menus.field_menu {
        build_field_menu(req, &theme.kit, menus.on_close_field, layer);
    }
}

fn build_field_menu<S: 'static>(
    req: &FieldMenuRequest,
    kit: &rune_kit::Kit,
    on_resolve: fn(&mut S, Option<&str>, &mut Tx),
    layer: &mut Vec<El>,
) {
    let p = req.point();
    let mut menu = Menu::new("linux-field-menu")
        .open(true)
        .at(p.x, p.y)
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            on_resolve(s, None, tx);
        });
    for entry in req.menu().entries() {
        match entry {
            PopupEntry::Separator => {
                menu = menu.separator();
            }
            PopupEntry::Item(item) => {
                let id = item.id().to_owned();
                let mut row_item = MenuItem::new(item.title())
                    .key(format!("linux-field-item-{id}"))
                    .disabled(!item.is_enabled())
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        on_resolve(s, Some(&id), tx);
                    });
                if item.is_checked() {
                    row_item = row_item.checked(true);
                }
                menu = menu.item(row_item);
            }
            _ => {}
        }
    }
    let _ = menu.build(kit, layer);
}

fn modal_scroll_style(k: &rune_kit::Kit) -> ScrollBarStyle {
    ScrollBarStyle::from_kit(k).always_visible()
}

fn mount_confirm_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    let Some(modal) = &state.confirm_modal else {
        return;
    };
    let k = &theme.kit;

    let is_uninstall_review = matches!(modal.action, GuiConfirmAction::UninstallApp { .. })
        && state.uninstall_review.is_some();
    let is_basket_confirm = matches!(
        modal.action,
        GuiConfirmAction::CleanCollectorBasket { .. } | GuiConfirmAction::CleanLargeFiles { .. }
    );
    let update_modal = matches!(modal.action, GuiConfirmAction::ApplyUpdate { .. });
    let update_force = matches!(modal.action, GuiConfirmAction::ApplyUpdate { force: true });
    let update_bg_work = if update_modal {
        state.active_background_work_for_update()
    } else {
        Vec::new()
    };
    let update_has_bg = !update_bg_work.is_empty();
    let update_changelog_notes = if update_modal {
        state
            .update_check
            .as_ref()
            .and_then(|u| u.notes_excerpt.as_deref())
            .map(str::trim)
            .filter(|n| !n.is_empty())
    } else {
        None
    };
    let update_needs_outer_scroll = update_modal && (update_has_bg || update_force);
    let has_inner_scroll = is_uninstall_review
        || (update_changelog_notes.is_some() && !update_needs_outer_scroll)
        || is_basket_confirm
        || matches!(
            &modal.action,
            GuiConfirmAction::CleanGitWorktrees { items, .. } if !items.is_empty()
        )
        || matches!(
            &modal.action,
            GuiConfirmAction::OptimizeGitRepos { targets, .. } if !targets.is_empty()
        )
        || matches!(
            &modal.action,
            GuiConfirmAction::CleanItems {
                section: GuiSection::DevCaches,
                items,
                ..
            } if !items.is_empty()
        );

    let mut content = if has_inner_scroll {
        col().w_full().min_w(0.0).shrink().min_h(0.0).gap(12.0)
    } else {
        col().w_full().min_w(0.0).gap(12.0)
    };

    let has_volume_prune_danger = matches!(
        &modal.action,
        GuiConfirmAction::CleanItems { items, mode, .. }
            if *mode != DeletionMode::DryRun && items.iter().any(clean_item_is_volume_prune)
    );
    let is_dev_caches_permanent = !has_volume_prune_danger
        && (matches!(
            &modal.action,
            GuiConfirmAction::CleanItems {
                section: GuiSection::DevCaches,
                mode: DeletionMode::Permanent,
                ..
            }
        ) || matches!(
            &modal.action,
            GuiConfirmAction::RunHygieneProfile { .. } if modal.mode == Some(DeletionMode::Permanent)
        ));
    let is_empty_trash_dry_run = matches!(modal.action, GuiConfirmAction::EmptyTrash)
        && modal.mode == Some(DeletionMode::DryRun);
    let show_destructive_mode_banner = has_volume_prune_danger
        || (!is_dev_caches_permanent
            && !is_empty_trash_dry_run
            && modal.is_danger
            && matches!(
                modal.mode,
                Some(DeletionMode::Permanent | DeletionMode::Shred)
            ))
        || (modal.is_danger
            && modal.mode.is_none()
            && matches!(
                modal.action,
                GuiConfirmAction::DeleteRecoverySession { .. }
                    | GuiConfirmAction::DeleteInstallTrace { .. }
                    | GuiConfirmAction::DeleteDiskSnapshot { .. }
                    | GuiConfirmAction::PruneVaultExpired
                    | GuiConfirmAction::EmptyTrash
            ));
    if show_destructive_mode_banner {
        let warning_key = if has_volume_prune_danger {
            "docker.modal_volume_danger_banner"
        } else if matches!(modal.action, GuiConfirmAction::EmptyTrash) {
            "recovery.trash.empty_danger_warning"
        } else if modal.mode == Some(DeletionMode::Shred) {
            "delete_mode.shred_warning"
        } else {
            "delete_mode.danger_warning"
        };
        content = content.child(
            row()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.danger.bg)
                .border(1.0, k.c.danger.border)
                .child(
                    text(tr(lang, warning_key))
                        .font(k.ty.ui_medium)
                        .color(k.c.danger.fg)
                        .wrap()
                        .w_full(),
                ),
        );
    } else if is_empty_trash_dry_run {
        content = content.child(
            row()
                .key("confirm-empty-trash-dry-run-note")
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(
                    text(tr(lang, "recovery.trash.empty_dry_run_note"))
                        .font(k.ty.ui_medium)
                        .color(k.c.info.fg)
                        .wrap()
                        .w_full(),
                ),
        );
    } else if is_dev_caches_permanent {
        let hint_key = if matches!(&modal.action, GuiConfirmAction::RunHygieneProfile { .. }) {
            "hygiene.permanent_delete_note"
        } else {
            "delete_mode.dev_permanent_hint"
        };
        content = content.child(
            row()
                .key("confirm-dev-permanent-hint")
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(
                    text(tr(lang, hint_key))
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg)
                        .wrap()
                        .w_full(),
                ),
        );
    }
    if let Some(breakdown) = confirm_elevated_trash_breakdown(state, &modal.action) {
        let detail = elevated_trash_warning_text(
            lang,
            breakdown.elevated_permanent_count,
            breakdown.trash_user_count,
        );
        content = content.child(callout_banner(
            theme,
            "confirm-elevated-permanent-warning",
            tr(lang, "clean.confirm.elevated_permanent_title"),
            detail,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    if let (GuiConfirmAction::UninstallApp { remnants_only, .. }, Some(review)) =
        (&modal.action, &state.uninstall_review)
    {
        if review.is_system_app {
            let reason_suffix = review
                .system_app_reason
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            content = content.child(callout_banner(
                theme,
                "confirm-system-app-warning",
                format!(
                    "{}: {} ({})",
                    tr(lang, "gui.apps.system_app_warning_title"),
                    review.app.name,
                    review.app.identifier
                ),
                format!(
                    "'{}' {}{reason_suffix}",
                    review.app.name,
                    tr(lang, "gui.apps.system_app_warning_body")
                ),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
                Vec::new(),
            ));
        }

        if let Some(official_warn) = &review.official_warning {
            content = content.child(callout_banner(
                theme,
                "confirm-official-uninstaller-warning",
                tr(lang, "gui.apps.official_uninstaller_warning_title"),
                official_warn,
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }

        let app_size_label = if *remnants_only {
            tr(lang, "gui.apps.remnants_only").to_string()
        } else {
            review
                .app
                .estimated_size_bytes
                .map(|b| format_bytes_localized(lang, b))
                .unwrap_or_else(|| "—".to_string())
        };
        let mut app_card = col()
            .key("confirm-uninstall-app-card")
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(tr(lang, "gui.apps.uninstall_target_label"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(spacer())
                    .child(text(app_size_label).font(k.ty.mono).color(k.c.text_accent)),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(&review.app.name)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink(),
                    )
                    .child(neutral_badge(
                        theme,
                        format_app_source_localized(lang, review.app.source),
                    )),
            )
            .child(
                text(&review.app.identifier)
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
            );
        if let Some(inst_path) = &review.app.install_path {
            app_card = app_card.child(
                text(inst_path.display().to_string())
                    .font(k.ty.mono)
                    .color(k.c.text_faint)
                    .truncate(),
            );
        }
        content = content.child(app_card);

        let (selected_cnt, selected_bytes) = review.selected_leftover_totals();
        let total_leftovers = review.leftovers.len();
        let all_selected = total_leftovers > 0 && selected_cnt == total_leftovers;

        let mut leftovers_box = col()
            .key("confirm-uninstall-leftovers")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .padding(10.0)
            .gap(8.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(format!(
                            "{} ({selected_cnt}/{total_leftovers} · {})",
                            tr(lang, "gui.apps.uninstall_leftovers_header"),
                            format_bytes_localized(lang, selected_bytes),
                        ))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .shrink(),
                    )
                    .child(
                        Button::new(tr(lang, "gui.apps.uninstall_leftovers_select_all"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .disabled(review.scanning || total_leftovers == 0 || all_selected)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetAllUninstallLeftovers(true));
                            })
                            .build(k)
                            .key("confirm-leftovers-select-all"),
                    )
                    .child(
                        Button::new(tr(lang, "gui.apps.uninstall_leftovers_deselect_all"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .disabled(review.scanning || selected_cnt == 0)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetAllUninstallLeftovers(false));
                            })
                            .build(k)
                            .key("confirm-leftovers-deselect-all"),
                    ),
            );

        if review.scanning {
            leftovers_box = leftovers_box.child(
                row()
                    .key("confirm-leftovers-scanning")
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(tr(lang, "gui.apps.uninstall_leftovers_scanning"))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            );
        } else if review.leftovers.is_empty() {
            let empty_msg = match &review.scan_error {
                Some(err) => format!("{} ({err})", tr(lang, "gui.apps.uninstall_leftovers_empty")),
                None => tr(lang, "gui.apps.uninstall_leftovers_empty").to_string(),
            };
            leftovers_box = leftovers_box.child(
                text(empty_msg)
                    .key("confirm-leftovers-empty")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        } else {
            let mut list_col = col()
                .key("confirm-leftovers-list")
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .max_h(210.0)
                .pr(12.0)
                .gap(4.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                });
            for (idx, choice) in review.leftovers.iter().enumerate() {
                let mut meta_row = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(4.0)
                    .center_y()
                    .flex_wrap()
                    .child(neutral_badge(
                        theme,
                        format_remnant_kind_localized(lang, choice.remnant.kind),
                    ));
                if choice.is_personal_data {
                    meta_row = meta_row.child(status_pill(
                        theme,
                        tr(lang, "gui.apps.uninstall_personal_data_tag"),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    ));
                }
                if choice.remnant.is_system_scoped() {
                    meta_row = meta_row.child(status_pill(
                        theme,
                        tr(lang, "gui.apps.uninstall_system_scoped_tag"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ));
                }
                let path_str = choice.remnant.path.display().to_string();
                let size_str = format_bytes_localized(lang, choice.remnant.size_bytes);
                list_col = list_col.child(
                    row()
                        .key(format!("confirm-leftover-row-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_01)
                        .border(1.0, k.c.border_weak)
                        .child(
                            Checkbox::new(choice.selected)
                                .label("")
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleUninstallLeftover(idx));
                                })
                                .build(k)
                                .key(format!("confirm-leftover-check-{idx}")),
                        )
                        .child(
                            col()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0)
                                .gap(2.0)
                                .child(meta_row)
                                .child(
                                    text(path_str)
                                        .font(k.ty.mono)
                                        .color(k.c.text_base)
                                        .truncate(),
                                ),
                        )
                        .child(text(size_str).font(k.ty.mono).color(k.c.text_accent)),
                );
            }
            leftovers_box = leftovers_box.child(list_col.scroll_bar_styled(modal_scroll_style(k)));
        }
        content = content.child(leftovers_box);
    }

    if !is_uninstall_review {
        content = content.child(
            text(&modal.message)
                .font(k.ty.body)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        );
    }

    if let Some((badge_level, badge_text)) = state.confirm_modal_elevation_badge() {
        let (fg, bg, border) = match badge_level {
            GuiToastLevel::Success => (k.c.success.fg, k.c.success.bg, k.c.success.border),
            GuiToastLevel::Info => (k.c.info.fg, k.c.info.bg, k.c.info.border),
            _ => (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
        };
        let label = if badge_level == GuiToastLevel::Success {
            format!("✓ {badge_text}")
        } else {
            badge_text.to_string()
        };
        content = content.child(
            row()
                .key("confirm-elevation-badge")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(bg)
                .border(1.0, border)
                .child(
                    text(label)
                        .font(k.ty.small_medium)
                        .color(fg)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    if update_modal && (update_has_bg || update_force) {
        let (fg, bg, border) = if update_force {
            (k.c.danger.fg, k.c.danger.bg, k.c.danger.border)
        } else {
            (k.c.warning.fg, k.c.warning.bg, k.c.warning.border)
        };
        let title_key = if update_has_bg {
            "update.bg_running_title"
        } else {
            "update.force_btn"
        };
        let hint_key = if update_force {
            "update.force_warning"
        } else {
            "update.gui_bg_pause_hint"
        };
        let body_text = if update_has_bg {
            format!("{}\n• {}", tr(lang, hint_key), update_bg_work.join("\n• "))
        } else {
            tr(lang, hint_key).to_string()
        };
        content = content.child(callout_banner(
            theme,
            "confirm-update-bg-warning",
            tr(lang, title_key),
            body_text,
            fg,
            bg,
            border,
            Vec::new(),
        ));
    }

    if let Some(notes) = update_changelog_notes {
        let mut changelog_card = col()
            .key("confirm-update-changelog")
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(8.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted);
        if !update_needs_outer_scroll {
            changelog_card = changelog_card.shrink().min_h(0.0);
        }
        let mut changelog_scroll = col()
            .key("confirm-update-changelog-scroll")
            .w_full()
            .min_w(0.0)
            .pr(12.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            });
        changelog_scroll = if update_needs_outer_scroll {
            changelog_scroll.min_h(96.0).max_h(160.0)
        } else {
            changelog_scroll.shrink().min_h(0.0).max_h(280.0)
        };
        content = content.child(
            changelog_card
                .child(
                    text(tr(lang, "update.release_notes"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    changelog_scroll
                        .child(render_markdown_compact(
                            theme,
                            "confirm-update-changelog-md",
                            notes,
                        ))
                        .scroll_bar_styled(modal_scroll_style(k)),
                ),
        );
    }

    if let GuiConfirmAction::RunHiddenSpaceInsightCleanup {
        label,
        path,
        action,
        command_display,
        impact_summary,
        ..
    } = &modal.action
    {
        let note_bg = if action.uses_trash() {
            k.c.info.bg
        } else {
            k.c.warning.bg
        };
        let note_border = if action.uses_trash() {
            k.c.info.border
        } else {
            k.c.warning.border
        };
        let note_fg = if action.uses_trash() {
            k.c.info.fg
        } else {
            k.c.warning.fg
        };
        let note_text = if action.uses_trash() {
            tr(lang, "disk.trash_safety_note")
        } else {
            tr(lang, "disk.hidden_insight_cli_note")
        };
        content = content.child(
            col()
                .key("confirm-insight-details")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(kv_row(
                    theme,
                    tr(lang, "disk.hidden_insight_label"),
                    label,
                    false,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "radar.col_path"),
                    path.display().to_string(),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "disk.hidden_insight_scope"),
                    impact_summary,
                    false,
                ))
                .child(copyable_command_box_localized(
                    theme,
                    lang,
                    "confirm-insight-command-box",
                    command_display,
                    tr(lang, "disk.hidden_insight_cmd_copied"),
                    dispatch,
                ))
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .padding(8.0)
                        .radius(k.radius.xs)
                        .fill(note_bg)
                        .border(1.0, note_border)
                        .child(
                            text(note_text)
                                .font(k.ty.small_medium)
                                .color(note_fg)
                                .wrap()
                                .w_full(),
                        ),
                ),
        );
    }

    if let GuiConfirmAction::CleanCollectorBasket { items, .. }
    | GuiConfirmAction::CleanLargeFiles { items, .. } = &modal.action
    {
        let risk_review = state.basket_risk_review.as_ref();
        if risk_review.is_some_and(|r| r.scanning) {
            content = content.child(callout_banner(
                theme,
                "confirm-basket-risk-scanning",
                tr(lang, "space_lens.basket_confirm_title"),
                tr(lang, "space_lens.basket_risk_scanning"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
                Vec::new(),
            ));
        }
        let mut basket_list = col()
            .key("confirm-basket-items-list")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .max_h(210.0)
            .pr(12.0)
            .gap(4.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            });
        for (idx, item) in items.iter().enumerate() {
            let kind_label = if item.is_dir {
                tr(lang, "gui.charts.folder")
            } else {
                tr(lang, "disk.kind_file")
            };
            let report = risk_review.and_then(|r| r.report_for_path(&item.path));
            let mut item_row = row()
                .key(format!("confirm-basket-item-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .child(neutral_badge(theme, kind_label));
            if report.is_some_and(|r| r.hard_blocked_reason.is_some()) {
                item_row = item_row.child(status_pill(
                    theme,
                    tr(lang, "space_lens.basket_badge_blocked"),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                ));
            } else if report.is_some_and(|r| r.has_nested_project_markers() || r.scan_truncated) {
                item_row = item_row.child(status_pill(
                    theme,
                    tr(lang, "space_lens.basket_badge_markers"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            } else if report.is_some_and(|r| r.is_cloud_placeholder) {
                item_row = item_row.child(status_pill(
                    theme,
                    tr(lang, "space_lens.basket_badge_cloud_only"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                ));
            }
            basket_list = basket_list.child(
                item_row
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
                        text(format_bytes_localized(lang, item.size_bytes))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                    ),
            );
        }
        content = content.child(
            col()
                .key("confirm-basket-items-box")
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(basket_list.scroll_bar_styled(modal_scroll_style(k))),
        );
        if let Some(review) = risk_review {
            if review.any_hard_blocked() {
                let mut blocked_lines: Vec<String> = review
                    .reports
                    .iter()
                    .filter_map(|r| {
                        r.hard_blocked_reason
                            .as_ref()
                            .map(|reason| format!("• {} ({reason})", r.path.display()))
                    })
                    .take(4)
                    .collect();
                blocked_lines.insert(
                    0,
                    tr(lang, "space_lens.basket_risk_blocked_note").to_string(),
                );
                content = content.child(callout_banner(
                    theme,
                    "confirm-basket-hard-blocked-warning",
                    tr(lang, "space_lens.basket_risk_blocked_title"),
                    blocked_lines.join("\n"),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                    Vec::new(),
                ));
            }
            if review.has_nested_project_markers_or_truncated() {
                let total_git: usize = review.reports.iter().map(|r| r.nested_git_count).sum();
                let total_env: usize = review.reports.iter().map(|r| r.nested_env_count).sum();
                let any_truncated = review.reports.iter().any(|r| r.scan_truncated);
                let mut detail_lines = Vec::new();
                if total_git > 0 || total_env > 0 {
                    let count_summary = match (total_git > 0, total_env > 0) {
                        (true, true) => {
                            let git_s =
                                tr_plural_fmt(lang, "gui_p.git_repo_markers", total_git, &[]);
                            let env_s = tr_plural_fmt(lang, "gui_p.env_files", total_env, &[]);
                            tr_fmt(
                                lang,
                                "gui_m.modal.nested_markers_pair",
                                &[("git", &git_s), ("env", &env_s)],
                            )
                        }
                        (true, false) => {
                            let git_s =
                                tr_plural_fmt(lang, "gui_p.git_repo_markers", total_git, &[]);
                            tr_fmt(
                                lang,
                                "gui_m.modal.nested_markers_found",
                                &[("markers", &git_s)],
                            )
                        }
                        (false, true) => {
                            let env_s = tr_plural_fmt(lang, "gui_p.env_files", total_env, &[]);
                            tr_fmt(
                                lang,
                                "gui_m.modal.nested_markers_found",
                                &[("markers", &env_s)],
                            )
                        }
                        (false, false) => String::new(),
                    };
                    detail_lines.push(count_summary);
                }
                for sample in review
                    .reports
                    .iter()
                    .flat_map(|r| {
                        r.nested_git_samples
                            .iter()
                            .chain(r.nested_env_samples.iter())
                    })
                    .take(5)
                {
                    detail_lines.push(format!("• {}", sample.display()));
                }
                if any_truncated {
                    detail_lines.push(tr(lang, "space_lens.basket_risk_truncated").to_string());
                }
                content = content.child(callout_banner(
                    theme,
                    "confirm-basket-marker-warning",
                    tr(lang, "space_lens.basket_risk_markers_title"),
                    detail_lines.join("\n"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                    Vec::new(),
                ));
            }
            if review.any_cloud_placeholder() {
                let mut providers: Vec<&str> = Vec::new();
                for p in review
                    .reports
                    .iter()
                    .filter(|r| r.is_cloud_placeholder)
                    .filter_map(|r| r.cloud_provider.as_deref())
                {
                    if !providers.contains(&p) {
                        providers.push(p);
                    }
                }
                let cloud_count = review
                    .reports
                    .iter()
                    .filter(|r| r.is_cloud_placeholder)
                    .count()
                    .max(1);
                let mut note =
                    tr_plural(lang, "gui_p.disk.cloud_placeholder_note", cloud_count).to_string();
                if !providers.is_empty() {
                    note = format!("{note} ({})", providers.join(", "));
                }
                content = content.child(callout_banner(
                    theme,
                    "confirm-basket-cloud-placeholder-warning",
                    tr_plural(lang, "gui_p.disk.cloud_placeholder_title", cloud_count),
                    note,
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                    Vec::new(),
                ));
            }
            if let Some(err) = &review.error {
                content = content.child(
                    text(err.clone())
                        .font(k.ty.small)
                        .color(k.c.warning.fg)
                        .wrap()
                        .w_full(),
                );
            }
        }
    }

    if let GuiConfirmAction::CleanGitWorktrees {
        items,
        dirty_names,
        unmerged_names,
        untracked_names,
        ..
    } = &modal.action
    {
        if !dirty_names.is_empty() {
            content = content.child(callout_banner(
                theme,
                "confirm-dirty-worktree-warning",
                tr(lang, "git_hygiene.badge_dirty"),
                format!(
                    "{} {}",
                    tr_plural(lang, "gui_p.git.confirm_dirty_warn", dirty_names.len()),
                    dirty_names.join(", ")
                ),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
                Vec::new(),
            ));
        }
        if !untracked_names.is_empty() {
            content = content.child(callout_banner(
                theme,
                "confirm-untracked-worktree-warning",
                tr(lang, "git_hygiene.badge_dirty"),
                format!(
                    "{} {}",
                    tr_plural(
                        lang,
                        "gui_p.git.confirm_untracked_warn",
                        untracked_names.len()
                    ),
                    untracked_names.join(", ")
                ),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
                Vec::new(),
            ));
        }
        if !unmerged_names.is_empty() {
            content = content.child(callout_banner(
                theme,
                "confirm-unmerged-worktree-warning",
                tr(lang, "git_hygiene.badge_unmerged"),
                format!(
                    "{} {}",
                    tr_plural(
                        lang,
                        "gui_p.git.confirm_unmerged_warn",
                        unmerged_names.len()
                    ),
                    unmerged_names.join(", ")
                ),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }
        if !items.is_empty() {
            let mut list = col().w_full().min_w(0.0).gap(6.0);
            for (idx, item) in items.iter().take(40).enumerate() {
                let cmd_or_path = match &item.method {
                    broomie_core::cleaners::CleanMethod::CliCommand { program, args } => {
                        format!("$ {program} {}", args.join(" "))
                    }
                    _ => item.path.display().to_string(),
                };
                list = list.child(
                    col()
                        .key(format!("confirm-worktree-item-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(2.0)
                        .radius(k.radius.xs)
                        .fill(k.c.layer_01)
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(8.0)
                                .center_y()
                                .child(
                                    text(&item.label)
                                        .font(k.ty.small_medium)
                                        .color(k.c.text_base)
                                        .wrap()
                                        .grow(1.0),
                                )
                                .child(
                                    text(format_bytes_localized(lang, item.size_bytes))
                                        .font(k.ty.mono)
                                        .color(k.c.text_accent),
                                ),
                        )
                        .child(
                            text(cmd_or_path)
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        ),
                );
            }
            content = content.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .shrink()
                    .min_h(0.0)
                    .padding(8.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        col()
                            .key("confirm-worktree-list")
                            .w_full()
                            .min_w(0.0)
                            .shrink()
                            .min_h(0.0)
                            .max_h(190.0)
                            .pr(12.0)
                            .scroll(ScrollSpec {
                                stick_bottom: false,
                            })
                            .child(list)
                            .scroll_bar_styled(modal_scroll_style(k)),
                    ),
            );
        }
    } else if let GuiConfirmAction::OptimizeGitRepos { targets, .. } = &modal.action
        && !targets.is_empty()
    {
        let mut list = col().w_full().min_w(0.0).gap(6.0);
        for (idx, req) in targets.iter().take(40).enumerate() {
            let repo_info = state
                .git_hygiene
                .as_ref()
                .and_then(|r| r.repos.iter().find(|repo| repo.repo_root == req.repo_root));
            let repo_bytes = repo_info.map(|r| r.git_dir_bytes).unwrap_or(0);
            let preset_key = match req.preset {
                GitRepoOptimizePreset::StandardSafe => "git_hygiene.repo.preset.standard",
                GitRepoOptimizePreset::DeepRepack => "git_hygiene.repo.preset.deep",
                GitRepoOptimizePreset::LfsPrune => "git_hygiene.repo.preset.lfs",
            };
            let cmds_preview = repo_info
                .map(|info| {
                    plan_git_repo_optimize_commands(info, req.preset)
                        .into_iter()
                        .map(|a| format!("$ git {}", a.join(" ")))
                        .collect::<Vec<_>>()
                        .join("  &&  ")
                })
                .unwrap_or_else(|| format!("$ git -C {} gc", req.repo_root.display()));
            list = list.child(
                col()
                    .key(format!("confirm-git-repo-opt-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(3.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_01)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(req.repo_root.display().to_string())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .grow(1.0),
                            )
                            .child(neutral_badge(theme, tr(lang, preset_key)))
                            .child(
                                text(format_bytes_localized(lang, repo_bytes))
                                    .font(k.ty.mono)
                                    .color(k.c.text_accent),
                            ),
                    )
                    .child(
                        text(cmds_preview)
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
        content = content.child(
            col()
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    col()
                        .key("confirm-git-repo-opt-list")
                        .w_full()
                        .min_w(0.0)
                        .shrink()
                        .min_h(0.0)
                        .max_h(190.0)
                        .pr(12.0)
                        .scroll(ScrollSpec {
                            stick_bottom: false,
                        })
                        .child(list)
                        .scroll_bar_styled(modal_scroll_style(k)),
                ),
        );
    } else if let GuiConfirmAction::CleanItems {
        section: GuiSection::DevCaches,
        items,
        ..
    } = &modal.action
        && !items.is_empty()
    {
        let has_docker_items = items
            .iter()
            .any(|i| i.cleaner_id == "dev.docker" || i.id.starts_with("dev.docker:"));
        if has_docker_items {
            let mut runtime_badges: Vec<String> = Vec::new();
            for item in items
                .iter()
                .filter(|i| i.cleaner_id == "dev.docker" || i.id.starts_with("dev.docker:"))
            {
                let rt = extract_docker_runtime_label(item);
                if !runtime_badges.contains(&rt) {
                    runtime_badges.push(rt);
                }
            }
            if !runtime_badges.is_empty() {
                let mut rt_strip = row()
                    .key("confirm-docker-runtime-badges")
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap();
                for rt in runtime_badges {
                    rt_strip = rt_strip.child(neutral_badge(theme, rt));
                }
                content = content.child(rt_strip);
            }
            content = content.child(
                text(tr(lang, "docker.modal_commands_hdr"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
        }

        let mut list = col().w_full().min_w(0.0).gap(6.0);
        for (idx, item) in items.iter().take(40).enumerate() {
            let is_docker_item =
                item.cleaner_id == "dev.docker" || item.id.starts_with("dev.docker:");
            let detail = match &item.method {
                broomie_core::cleaners::CleanMethod::CliCommand { program, args } => {
                    format!("$ {program} {}", args.join(" "))
                }
                _ => item.path.display().to_string(),
            };
            let mut item_hdr = row().w_full().min_w(0.0).gap(8.0).center_y();
            if is_docker_item {
                item_hdr = item_hdr.child(neutral_badge(theme, extract_docker_runtime_label(item)));
            }
            item_hdr = item_hdr
                .child(
                    text(&item.label)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0),
                )
                .child(
                    text(format_bytes_localized(lang, item.size_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_accent),
                );
            list = list.child(
                col()
                    .key(format!("confirm-dev-item-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(2.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_01)
                    .child(item_hdr)
                    .child(
                        text(detail)
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
        if items.len() > 40 {
            list = list.child(
                text(tr_plural_fmt(
                    lang,
                    "gui_p.more_items",
                    items.len() - 40,
                    &[],
                ))
                .font(k.ty.small)
                .color(k.c.text_muted),
            );
        }
        content = content.child(
            col()
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    col()
                        .key("confirm-clean-items-list")
                        .w_full()
                        .min_w(0.0)
                        .shrink()
                        .min_h(0.0)
                        .max_h(190.0)
                        .pr(12.0)
                        .scroll(ScrollSpec {
                            stick_bottom: false,
                        })
                        .child(list)
                        .scroll_bar_styled(modal_scroll_style(k)),
                ),
        );

        if items.iter().any(clean_item_is_volume_prune) {
            let (unused_vols, details_known) = extract_unused_volumes_from_clean_items(
                items,
                state.dev_infra.as_ref().map(|d| &d.containers),
            );
            if !unused_vols.is_empty() {
                let mut vol_list = col().w_full().min_w(0.0).gap(4.0);
                for (v_idx, vol) in unused_vols.iter().enumerate() {
                    let rt_badge = vol
                        .runtime_label
                        .clone()
                        .unwrap_or_else(|| "Docker".to_string());
                    let is_sandbox = classify_agent_sandbox_tag(&vol.name).is_some();
                    let mut vrow = row()
                        .key(format!("confirm-docker-vol-{v_idx}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(neutral_badge(theme, rt_badge))
                        .child(
                            text(format!("{} ({})", vol.name, vol.driver))
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .wrap()
                                .grow(1.0),
                        );
                    if is_sandbox {
                        vrow = vrow.child(status_pill(
                            theme,
                            tr(lang, "docker.badge_agent_sandbox"),
                            k.c.warning.fg,
                            k.c.warning.bg,
                            k.c.warning.border,
                        ));
                    }
                    vrow = vrow.child(
                        text(format_bytes_localized(lang, vol.size_bytes))
                            .font(k.ty.mono)
                            .color(k.c.danger.fg),
                    );
                    vol_list = vol_list.child(vrow);
                }
                content = content.child(
                    col()
                        .key("confirm-docker-unused-volumes-card")
                        .w_full()
                        .min_w(0.0)
                        .shrink()
                        .min_h(0.0)
                        .padding(8.0)
                        .gap(6.0)
                        .radius(k.radius.sm)
                        .fill(k.c.danger.bg)
                        .border(1.0, k.c.danger.border)
                        .child(
                            text(tr(lang, "docker.modal_volume_list_hdr"))
                                .font(k.ty.small_medium)
                                .color(k.c.danger.fg),
                        )
                        .child(
                            col()
                                .key("confirm-docker-unused-volumes-list")
                                .w_full()
                                .min_w(0.0)
                                .shrink()
                                .min_h(0.0)
                                .max_h(140.0)
                                .pr(12.0)
                                .scroll(ScrollSpec {
                                    stick_bottom: false,
                                })
                                .child(vol_list)
                                .scroll_bar_styled(modal_scroll_style(k)),
                        ),
                );
            } else if !details_known || unused_vols.is_empty() {
                content = content.child(
                    row()
                        .key("confirm-docker-volume-unverified-warn")
                        .w_full()
                        .padding(8.0)
                        .radius(k.radius.sm)
                        .fill(k.c.danger.bg)
                        .border(1.0, k.c.danger.border)
                        .child(
                            text(tr(lang, "docker.modal_volume_unverified_warn"))
                                .font(k.ty.small_medium)
                                .color(k.c.danger.fg)
                                .wrap()
                                .w_full(),
                        ),
                );
            }
        }
    }

    if let Some(diff) = modal.dry_run_diff_preview() {
        let items_phrase = tr_plural_fmt(lang, "gui_p.items", diff.total_count, &[]);
        let bytes_str = format_bytes_localized(lang, diff.total_bytes);
        let paths_phrase = tr_plural_fmt(lang, "gui_p.paths", diff.distinct_paths, &[]);
        let mut diff_card = col()
            .key("confirm-dry-run-diff-preview")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.info.border)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(tr(lang, "cleaner.dry_run_diff_title"))
                            .font(k.ty.small_medium)
                            .color(k.c.info.fg)
                            .grow(1.0),
                    )
                    .child(neutral_badge(theme, tr(lang, "delete_mode.dry_run"))),
            )
            .child(
                text(tr_fmt(
                    lang,
                    "gui_m.modal.dry_run_diff_summary",
                    &[
                        ("items", &items_phrase),
                        ("bytes", &bytes_str),
                        ("paths", &paths_phrase),
                    ],
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );
        if diff.entries.is_empty() {
            diff_card = diff_card.child(
                text(tr(lang, "cleaner.dry_run_diff_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            );
        } else {
            let mut diff_list = col().w_full().min_w(0.0).gap(4.0);
            for (idx, entry) in diff.entries.iter().take(24).enumerate() {
                diff_list = diff_list.child(
                    row()
                        .key(format!("confirm-diff-entry-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(5.0)
                        .gap(6.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_01)
                        .child(neutral_badge(theme, &entry.operation))
                        .child(
                            text(&entry.path)
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_bytes_localized(lang, entry.bytes))
                                .font(k.ty.mono)
                                .color(k.c.text_accent),
                        ),
                );
            }
            if diff.entries.len() > 24 {
                diff_list = diff_list.child(
                    text(tr_fmt(
                        lang,
                        "modal.more",
                        &[("count", &(diff.entries.len() - 24).to_string())],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                );
            }
            diff_card = diff_card.child(
                col()
                    .key("confirm-dry-run-diff-scroll")
                    .w_full()
                    .min_w(0.0)
                    .shrink()
                    .min_h(0.0)
                    .max_h(160.0)
                    .pr(10.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(diff_list)
                    .scroll_bar_styled(modal_scroll_style(k)),
            );
        }
        content = content.child(diff_card);
    }

    if let GuiConfirmAction::CloseLocksAndRetry {
        failed_operation,
        lock_report,
        ..
    } = &modal.action
    {
        let mut lock_box = col()
            .key("confirm-auto-locksmith-box")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.warning.border)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{} ({failed_operation})", tr(lang, "locks.title")))
                            .font(k.ty.small_medium)
                            .color(k.c.warning.fg)
                            .grow(1.0),
                    )
                    .child(neutral_badge(
                        theme,
                        tr(
                            lang,
                            if lock_report.used_helper {
                                "locks.badge_helper"
                            } else {
                                "locks.badge_userspace"
                            },
                        ),
                    )),
            );
        for (idx, h) in lock_report.holders.iter().take(20).enumerate() {
            lock_box = lock_box.child(
                row()
                    .key(format!("confirm-lock-holder-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(6.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_01)
                    .child(neutral_badge(theme, format!("PID {}", h.pid)))
                    .child(
                        text(&h.process_name)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base),
                    )
                    .child(neutral_badge(theme, &h.access_mode))
                    .child(
                        text(h.matched_path.display().to_string())
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        }
        content = content.child(lock_box);
    }

    if matches!(modal.action, GuiConfirmAction::WipeFreeSpace { .. }) {
        content = content.child(callout_banner(
            theme,
            "confirm-wipe-free-ssd-warning",
            tr(lang, "cleaner.wipe_free_title"),
            tr(lang, "cleaner.wipe_free_ssd_warning"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    if matches!(
        modal.action,
        GuiConfirmAction::QuarantineFile { .. }
            | GuiConfirmAction::RestoreQuarantinedFile { .. }
            | GuiConfirmAction::PurgeQuarantinedFile { .. }
    ) {
        content = content.child(
            row()
                .key("confirm-quarantine-crypto-badges")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(neutral_badge(theme, tr(lang, "quarantine.aead_badge")))
                .child(neutral_badge(theme, tr(lang, "quarantine.blake3_verified"))),
        );
    }

    if modal.item_count > 0 || modal.total_bytes > 0 || modal.mode.is_some() {
        let mut summary_box = col()
            .key("confirm-summary-box")
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted);
        if modal.item_count > 0 {
            summary_box = summary_box.child(kv_row(
                theme,
                tr(lang, "gui.modal.confirm_summary_items"),
                modal.item_count.to_string(),
                true,
            ));
        }
        if modal.total_bytes > 0 {
            if matches!(modal.action, GuiConfirmAction::UninstallApp { .. }) {
                summary_box = summary_box.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(tr(lang, "gui.modal.confirm_summary_size"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            RollingText::new(
                                "uninstall-confirm-total-rolling",
                                format_bytes_localized(lang, modal.total_bytes),
                            )
                            .font(theme.ty_mono_num)
                            .color(k.c.bg_accent)
                            .duration(0.42)
                            .reduced_motion(reduced_motion)
                            .build(k),
                        ),
                );
            } else {
                summary_box = summary_box.child(kv_row(
                    theme,
                    tr(lang, "gui.modal.confirm_summary_size"),
                    format_bytes_localized(lang, modal.total_bytes),
                    true,
                ));
            }
        }
        if let Some(mode) = modal.mode {
            summary_box = summary_box.child(kv_row(
                theme,
                tr(lang, "gui.modal.confirm_mode"),
                format_deletion_mode_localized(lang, mode),
                false,
            ));
        }
        content = content.child(summary_box);
    }

    if modal.requires_checkbox {
        let checkbox_key = if matches!(modal.action, GuiConfirmAction::EmptyTrash) {
            "recovery.trash.empty_confirm_checkbox"
        } else if is_basket_confirm
            && state
                .basket_risk_review
                .as_ref()
                .is_some_and(|r| r.has_nested_project_markers_or_truncated())
        {
            "space_lens.basket_risk_checkbox"
        } else {
            "delete_mode.confirm_checkbox"
        };
        content = content.child(
            Checkbox::new(modal.danger_acknowledged)
                .label(tr(lang, checkbox_key))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    let next = !s
                        .gui()
                        .confirm_modal
                        .as_ref()
                        .is_some_and(|m| m.danger_acknowledged);
                    dispatch(s, tx, GuiAction::SetConfirmDangerAck(next));
                })
                .build(k)
                .key("confirm-danger-ack"),
        );
    }

    let uninstall_blocked_by_scan = matches!(modal.action, GuiConfirmAction::UninstallApp { .. })
        && state.uninstall_review.as_ref().is_some_and(|r| {
            r.scanning
                || (matches!(
                    modal.action,
                    GuiConfirmAction::UninstallApp {
                        remnants_only: true,
                        ..
                    }
                ) && r.selected_leftover_totals().0 == 0)
        });
    let normal_update_blocked = update_modal && !update_force && update_has_bg;
    let basket_blocked = is_basket_confirm
        && state.basket_risk_review.as_ref().is_some_and(|r| {
            r.scanning
                || matches!(
                    &modal.action,
                    GuiConfirmAction::CleanCollectorBasket { items, .. }
                    | GuiConfirmAction::CleanLargeFiles { items, .. }
                        if !r.is_ready_for(items) || r.all_hard_blocked(items)
                )
        });
    let empty_trash_blocked = matches!(modal.action, GuiConfirmAction::EmptyTrash)
        && (state.recovery_trash_scanning
            || (modal.mode != Some(DeletionMode::DryRun)
                && state.recovery.loaded_once
                && !state.recovery_trash_reload_needed
                && modal.item_count == 0
                && modal.total_bytes == 0
                && state.post_clean_trash_pending_bytes == 0
                && state.recovery.trash_permission_notices.is_empty()));
    let can_execute = (!modal.requires_checkbox || modal.danger_acknowledged)
        && !uninstall_blocked_by_scan
        && !normal_update_blocked
        && !basket_blocked
        && !empty_trash_blocked;
    let exec_label = if is_uninstall_review {
        tr(lang, "gui.apps.uninstall_confirm_btn")
    } else if matches!(modal.action, GuiConfirmAction::CloseLocksAndRetry { .. }) {
        tr(lang, "locks.modal_confirm_btn")
    } else if matches!(modal.action, GuiConfirmAction::EmptyTrash) {
        tr(
            lang,
            if modal.mode == Some(DeletionMode::DryRun) {
                "recovery.trash.empty_dry_run_btn"
            } else {
                "recovery.trash.empty_btn_danger"
            },
        )
    } else if update_force {
        tr(lang, "update.force_btn")
    } else if update_modal {
        tr(lang, "update.apply_btn")
    } else if let GuiConfirmAction::OptimizeGitRepos { dry_run, .. } = &modal.action {
        tr(
            lang,
            if *dry_run {
                "git_hygiene.repo.confirm_dry_run_btn"
            } else {
                "git_hygiene.repo.confirm_live_btn"
            },
        )
    } else if modal.is_danger {
        tr(lang, "gui.modal.btn_execute_danger")
    } else if is_dev_caches_permanent {
        tr(lang, "delete_mode.dev_clean_btn")
    } else {
        tr(lang, "gui.modal.btn_run")
    };
    let exec_btn = Button::new(exec_label)
        .variant(if modal.is_danger {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Submit
        })
        .disabled(!can_execute)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ConfirmModalExecute);
        })
        .build(k)
        .key("confirm-execute-btn");

    let cancel_btn = Button::new(tr(lang, "modal.btn_cancel"))
        .variant(ButtonVariant::Ghost)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ConfirmModalCancel);
        })
        .build(k)
        .key("confirm-cancel-btn");

    let mut footer = row()
        .key("confirm-modal-footer")
        .w_full()
        .gap(8.0)
        .justify_end()
        .child(cancel_btn)
        .child(exec_btn);
    if update_modal && !update_force && update_has_bg {
        footer = footer.child(
            Button::new(tr(lang, "update.force_btn"))
                .variant(ButtonVariant::Danger)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ConfirmForceUpdate);
                })
                .build(k)
                .key("confirm-force-update-btn"),
        );
    }

    let main_region = if has_inner_scroll {
        content
    } else if update_needs_outer_scroll {
        col()
            .key("confirm-modal-scroll")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .pr(10.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar_styled(modal_scroll_style(k))
    } else {
        col()
            .key("confirm-modal-scroll")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k)
    };

    let body = col()
        .key("confirm-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(main_region)
        .child(footer);

    let dialog_width = if is_uninstall_review || update_changelog_notes.is_some() {
        580.0
    } else if is_basket_confirm {
        560.0
    } else {
        500.0
    };
    Dialog::new("confirm", &modal.title)
        .open(true)
        .width(dialog_width)
        .fit()
        .close_button(false)
        .on_close(|s: &mut S| {
            s.cancel_task_slot(crate::state::TaskSlot::BasketRisk);
            let gui = s.gui_mut();
            gui.clear_confirm_modal_state();
            gui.maybe_flush_pending_update_popup();
        })
        .child(body)
        .build(k, layer);
}

fn mount_running_apps_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    let Some(modal) = &state.running_apps_modal else {
        return;
    };
    let k = &theme.kit;

    let mut content = col().w_full().min_w(0.0).shrink().min_h(0.0).gap(10.0);

    content = content.child(
        text(tr(lang, "running_apps.modal_desc"))
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    );

    if let Some(probe_err) = &modal.report.probe_error {
        content = content.child(callout_banner(
            theme,
            "running-apps-probe-error",
            tr(lang, "running_apps.probe_error"),
            probe_err,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }
    if modal.has_still_running_after_quit() {
        content = content.child(callout_banner(
            theme,
            "running-apps-still-running",
            tr(lang, "running_apps.still_running_warn"),
            modal
                .last_quit_report
                .as_ref()
                .map(|r| {
                    r.still_running
                        .iter()
                        .map(|p| format!("{} (PID {})", p.name, p.pid))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default(),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }
    if let Some(err) = &modal.status_error {
        content = content.child(callout_banner(
            theme,
            "running-apps-status-error",
            err.as_str(),
            "",
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
            Vec::new(),
        ));
    }

    let mut groups_col = col()
        .key("running-apps-list")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .max_h(260.0)
        .pr(10.0)
        .gap(6.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        });

    for (idx, group) in modal.report.groups.iter().enumerate() {
        let checked = group.terminable && modal.selected_group_keys.contains(&group.group_key);
        let toggle_key = group.group_key.clone();
        let kind_label = match group.kind {
            BlockingProcessKind::GuiApp => tr(lang, "running_apps.badge_gui_app"),
            BlockingProcessKind::CliOrBackground => tr(lang, "running_apps.badge_cli"),
            BlockingProcessKind::BuildProcess => tr(lang, "running_apps.badge_build"),
            BlockingProcessKind::ProtectedAncestor => tr(lang, "running_apps.badge_protected"),
            BlockingProcessKind::SystemService => tr(lang, "running_apps.badge_system"),
        };
        let pids_preview = group
            .processes
            .iter()
            .take(3)
            .map(|p| p.pid.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let extra_pids = group.processes.len().saturating_sub(3);
        let pid_suffix = if extra_pids > 0 {
            format!("{} (+{extra_pids})", pids_preview)
        } else {
            pids_preview
        };
        let affected_size = format_bytes_localized(lang, group.total_affected_bytes);
        let detail_line = tr_plural_fmt(
            lang,
            "gui_p.modal_item_pid_summary",
            group.affected_item_ids.len(),
            &[("bytes", &affected_size), ("pid_suffix", &pid_suffix)],
        );
        let kind_pill = if group.terminable {
            neutral_badge(theme, kind_label)
        } else {
            status_pill(
                theme,
                kind_label,
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
        };
        let mut info_col = col()
            .grow(1.0)
            .min_w(0.0)
            .gap(3.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(&group.display_name)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .truncate(),
                    )
                    .child(kind_pill)
                    .child(neutral_badge(
                        theme,
                        format!("{} PID", group.processes.len()),
                    )),
            )
            .child(
                text(detail_line)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        if !group.terminable {
            let reason = group
                .non_terminable_reason
                .as_deref()
                .unwrap_or_else(|| tr(lang, "running_apps.non_terminable_hint"));
            info_col = info_col.child(
                text(reason)
                    .font(k.ty.small)
                    .color(k.c.warning.fg)
                    .wrap()
                    .w_full(),
            );
        }

        groups_col = groups_col.child(
            row()
                .key(format!("running-app-group-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .child(
                    Checkbox::new(checked)
                        .label("")
                        .disabled(!group.terminable || modal.busy)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleRunningAppGroup(toggle_key.clone()));
                        })
                        .build(k)
                        .key(format!("running-app-check-{idx}")),
                )
                .child(info_col),
        );
    }

    content = content.child(groups_col.scroll_bar_styled(modal_scroll_style(k)));

    let selected_targets_count = modal.selected_quit_targets().len();
    let mut footer = row()
        .key("running-apps-modal-footer")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .justify_end()
        .child(
            Button::new(tr(lang, "modal.btn_cancel"))
                .variant(ButtonVariant::Ghost)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunningAppsCancel);
                })
                .build(k)
                .key("running-apps-cancel-btn"),
        )
        .child(
            Button::new(tr(lang, "running_apps.btn_recheck"))
                .variant(ButtonVariant::Ghost)
                .disabled(modal.busy)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunningAppsRecheck);
                })
                .build(k)
                .key("running-apps-recheck-btn"),
        )
        .child(
            Button::new(tr(lang, "running_apps.btn_skip_clean"))
                .variant(ButtonVariant::Outline)
                .disabled(modal.busy)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunningAppsSkipRunningAndClean);
                })
                .build(k)
                .key("running-apps-skip-btn"),
        );

    if modal.has_still_running_after_quit() {
        footer = footer.child(
            Button::new(tr(lang, "running_apps.btn_force_quit"))
                .variant(ButtonVariant::Danger)
                .disabled(modal.busy || selected_targets_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunningAppsQuitSelected { force: true });
                })
                .build(k)
                .key("running-apps-force-quit-btn"),
        );
    }

    footer = footer.child(
        Button::new(tr(lang, "running_apps.btn_quit_clean"))
            .variant(ButtonVariant::Submit)
            .disabled(modal.busy || selected_targets_count == 0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RunningAppsQuitSelected { force: false });
            })
            .build(k)
            .key("running-apps-quit-btn"),
    );

    let body = col()
        .key("running-apps-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(content)
        .child(footer);

    Dialog::new("running-apps", tr(lang, "running_apps.modal_title"))
        .open(true)
        .width(580.0)
        .fit()
        .close_button(false)
        .on_close(|s: &mut S| {
            let gui = s.gui_mut();
            gui.running_apps_modal = None;
            gui.pending_blocker_check = None;
            gui.ready_action_after_blocker_check = None;
            gui.busy = false;
            gui.maybe_flush_pending_update_popup();
        })
        .child(body)
        .build(k, layer);
}

fn mount_update_available_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    let Some(upd) = &state.update_available_modal else {
        return;
    };
    let k = &theme.kit;
    let cur = broomie_core::strip_v_prefix(&upd.current_version);
    let lat = broomie_core::strip_v_prefix(&upd.latest_version);
    let external_info = state.external_update_manager_details();
    let is_external = external_info.is_some();

    let mut content = col().w_full().min_w(0.0).shrink().min_h(0.0).gap(12.0);
    content = content.child(
        text(tr(lang, "update.popup_subtitle"))
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    );

    let mut version_card = col()
        .key("update-popup-summary")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(status_pill(
                    theme,
                    format!("v{cur} -> v{lat}"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ))
                .child(neutral_badge(
                    theme,
                    tr(lang, state.update_method.i18n_key()),
                )),
        );

    if let Some((mgr, pkg, cmd)) = &external_info {
        version_card = version_card
            .child(callout_banner(
                theme,
                "update-popup-external-banner",
                format!("{}: {mgr} ({pkg})", tr(lang, "update.method_label")),
                tr(lang, "update.external_pkg_hint"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
                Vec::new(),
            ))
            .child(
                text(tr(lang, "update.external_pkg_cmd_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(copyable_command_box_localized(
                theme,
                lang,
                "update-popup-external-cmd",
                cmd,
                tr(lang, "update.external_pkg_copied"),
                dispatch,
            ));
    } else {
        let (planned_asset, _, planned_size) = state.planned_update_asset_display(upd);
        if let Some(asset_name) = planned_asset.as_deref().filter(|a| !a.is_empty()) {
            let asset_val = match planned_size {
                Some(sz) if sz > 0 => {
                    format!("{asset_name} ({})", format_bytes_localized(lang, sz))
                }
                _ => asset_name.to_string(),
            };
            version_card = version_card.child(kv_row(
                theme,
                tr(lang, "update.asset_label"),
                asset_val,
                true,
            ));
        }
    }
    content = content.child(version_card);

    let channel_labels = [
        tr(lang, "gui_m.update.channel_stable"),
        tr(lang, "gui_m.update.channel_beta"),
    ];
    let channel_idx = Some(match state.config.update_channel {
        UpdateChannel::Stable => 0,
        UpdateChannel::Beta => 1,
    });
    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(tr(lang, "gui_m.update.channel_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(
                SegmentedControl::new(&channel_labels, channel_idx)
                    .fit()
                    .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                        let next = if idx == 1 {
                            UpdateChannel::Beta
                        } else {
                            UpdateChannel::Stable
                        };
                        dispatch(s, tx, GuiAction::SetUpdateChannel(next));
                    })
                    .build(k)
                    .key("update-popup-channel-seg"),
            ),
    );

    if state.update_applying {
        let prog = state.update_progress.as_ref();
        let frac = prog.map_or(0.0, |p| p.overall_fraction().clamp(0.0, 1.0));
        let stage_label = prog.map_or_else(
            || tr(lang, "update.applying").to_string(),
            |p| format!("{} ({:.0}%)", tr(lang, p.stage.i18n_key()), frac * 100.0),
        );
        content = content.child(
            col()
                .key("update-popup-progress-box")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(stage_label)
                                .key("update-popup-progress-label")
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "update.cancel_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .disabled(prog.is_some_and(|p| {
                                    !matches!(
                                        p.stage,
                                        UpdateStage::Checking | UpdateStage::Downloading
                                    )
                                }))
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::CancelRunningTask(TaskSlot::Update));
                                })
                                .build(k)
                                .key("update-popup-cancel-btn"),
                        ),
                )
                .child(
                    Progress::new(Some(frac))
                        .build(k)
                        .key("update-popup-progress-bar"),
                ),
        );
    }

    let notes_body = if let Some(notes) = upd
        .notes_excerpt
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        render_markdown_compact(theme, "update-popup-changelog-md", notes)
    } else {
        text(tr(lang, "update.no_release_notes"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
    };

    content = content.child(
        col()
            .key("update-popup-changelog")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .padding(10.0)
            .gap(8.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                text(tr(lang, "update.release_notes"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(
                col()
                    .key("update-popup-changelog-scroll")
                    .w_full()
                    .min_w(0.0)
                    .shrink()
                    .min_h(0.0)
                    .max_h(220.0)
                    .pr(10.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(notes_body)
                    .scroll_bar_styled(modal_scroll_style(k)),
            ),
    );

    let mut footer = row()
        .key("update-popup-footer")
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            Button::new(tr(lang, "update.skip_version_btn"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SkipUpdateVersion);
                })
                .build(k)
                .key("update-popup-skip-btn"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "update.remind_later_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RemindLaterUpdatePopup);
                })
                .build(k)
                .key("update-popup-later-btn"),
        );

    if is_external {
        footer = footer.child(
            Button::new(tr(lang, "update.open_release_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenUpdateReleaseUrl);
                })
                .build(k)
                .key("update-popup-open-release-btn"),
        );
    } else {
        footer = footer
            .child(
                Button::new(tr(lang, "update.open_release_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenUpdateReleaseUrl);
                    })
                    .build(k)
                    .key("update-popup-open-release-btn"),
            )
            .child(
                Button::new(tr(lang, "gui_m.update.download_and_restart_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(state.update_applying)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DownloadAndRestartUpdate);
                    })
                    .build(k)
                    .key("update-popup-update-btn"),
            );
    }

    let body = col()
        .key("update-available-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(content)
        .child(footer);

    Dialog::new("update-available", tr(lang, "update.popup_title"))
        .open(true)
        .width(560.0)
        .fit()
        .close_button(false)
        .on_close(|s: &mut S| {
            s.gui_mut().remind_later_update_popup();
        })
        .child(body)
        .build(k, layer);
}

fn elevated_trash_warning_text(lang: Language, elev_count: usize, trash_count: usize) -> String {
    let elev_phrase = tr_plural_fmt(lang, "gui_p.admin_items", elev_count, &[]);
    if trash_count > 0 {
        let trash_phrase = tr_plural_fmt(lang, "gui_p.user_items", trash_count, &[]);
        tr_fmt(
            lang,
            "gui_m.modal.elevated_trash_mixed_warning",
            &[("elev", &elev_phrase), ("trash", &trash_phrase)],
        )
    } else {
        tr_fmt(
            lang,
            "gui_m.modal.elevated_trash_only_warning",
            &[("elev", &elev_phrase)],
        )
    }
}

fn confirm_elevated_trash_breakdown(
    state: &GuiState,
    action: &GuiConfirmAction,
) -> Option<broomie_core::CleanBatchModeBreakdown> {
    if state.profile.privilege != PrivilegeLevel::User {
        return None;
    }
    if matches!(
        action,
        GuiConfirmAction::UninstallApp {
            remnants_only: false,
            mode: DeletionMode::Trash,
            ..
        }
    ) {
        let items = state.uninstall_preview_items_for_action(action);
        let breakdown = broomie_core::classify_clean_batch_modes(&items, state.profile.privilege);
        return (breakdown.elevated_permanent_count > 0).then_some(breakdown);
    }
    let (items, mode) = match action {
        GuiConfirmAction::CleanItems { items, mode, .. }
        | GuiConfirmAction::CleanGitWorktrees { items, mode, .. }
        | GuiConfirmAction::CleanMediaDuplicates { items, mode }
        | GuiConfirmAction::CleanExactDuplicates { items, mode }
        | GuiConfirmAction::CleanHygiene { items, mode }
        | GuiConfirmAction::CleanBrokenFiles { items, mode }
        | GuiConfirmAction::CleanOrphans { items, mode }
        | GuiConfirmAction::CleanExternalVolume { items, mode } => (items.as_slice(), *mode),
        _ => return None,
    };
    if mode != DeletionMode::Trash {
        return None;
    }
    let breakdown = broomie_core::classify_clean_batch_modes(items, state.profile.privilege);
    (breakdown.elevated_permanent_count > 0).then_some(breakdown)
}

fn mount_elevation_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    let Some(prompt) = &state.elevation_prompt else {
        return;
    };
    let k = &theme.kit;

    let mut content = col().w_full().min_w(0.0).gap(10.0);

    // Summary of what needs elevation
    let (target_summary, cmd_preview) = if let Some(rec) = &prompt.optimization {
        let cmd = match &rec.action {
            broomie_core::OptimizationAction::Command {
                program,
                args,
                requires_elevation,
                ..
            } => {
                if let Some(plan) = requires_elevation {
                    format_elevation_plan_command(plan)
                } else {
                    format!("{program} {}", args.join(" "))
                }
            }
            broomie_core::OptimizationAction::Advisory { .. } => String::new(),
        };
        (rec.title.clone(), cmd)
    } else if !prompt.elevated_items.is_empty() {
        let preview_cmds = prompt
            .elevated_items
            .iter()
            .map(|(_, plan)| format_elevation_plan_command(plan))
            .collect::<Vec<_>>()
            .join("\n");
        let summary = if prompt.elevated_items.len() == 1 {
            prompt.elevated_items[0].0.label.clone()
        } else {
            format!(
                "{} {}",
                prompt.elevated_items.len(),
                tr(lang, "gui.elevate.items_suffix")
            )
        };
        (summary, preview_cmds)
    } else {
        match &prompt.target {
            crate::state::ElevationTarget::TouchId { enabled, dry_run } => (
                format!(
                    "{} ({}{})",
                    tr(lang, "macos.touchid_title"),
                    if *enabled {
                        tr(lang, "gui.apps.startup_enabled")
                    } else {
                        tr(lang, "gui.apps.startup_disabled")
                    },
                    if *dry_run {
                        format!(", {}", tr(lang, "gui.opt.dry_run"))
                    } else {
                        String::new()
                    }
                ),
                "sudo tee /etc/pam.d/sudo_local".to_string(),
            ),
            crate::state::ElevationTarget::Slim { paths, dry_run } => {
                let dry_suffix = if *dry_run {
                    format!(", {}", tr(lang, "gui.opt.dry_run"))
                } else {
                    String::new()
                };
                (
                    tr_plural_fmt(
                        lang,
                        "gui_p.slimmer_bundles_target",
                        paths.len(),
                        &[
                            ("title", tr(lang, "gui.elevate.slimmer_title")),
                            ("dry_suffix", &dry_suffix),
                        ],
                    ),
                    "sudo lipo -thin arm64 ...".to_string(),
                )
            }
            _ => (
                tr(lang, "gui.elevate.default_target").to_string(),
                String::new(),
            ),
        }
    };

    content = content.child(kv_row(
        theme,
        tr(lang, "modal.elevate_target"),
        target_summary,
        false,
    ));

    if matches!(
        prompt.target,
        crate::state::ElevationTarget::CleanBatch {
            mode: DeletionMode::Trash,
            allow_permanent_for_elevated: true,
            ..
        } | crate::state::ElevationTarget::UninstallApp {
            mode: DeletionMode::Trash,
            allow_permanent_for_elevated: true,
            ..
        }
    ) && !prompt.elevated_items.is_empty()
    {
        let breakdown =
            broomie_core::classify_clean_batch_modes(&prompt.items, state.profile.privilege);
        let detail = elevated_trash_warning_text(
            lang,
            breakdown
                .elevated_permanent_count
                .max(prompt.elevated_items.len()),
            breakdown.trash_user_count,
        );
        content = content.child(callout_banner(
            theme,
            "elevation-permanent-warning",
            tr(lang, "clean.confirm.elevated_permanent_title"),
            detail,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    if !cmd_preview.is_empty() {
        content = content.child(copyable_command_box_localized(
            theme,
            lang,
            "elevation-copy-cmd",
            &cmd_preview,
            tr(lang, "gui.elevate.copied"),
            dispatch,
        ));
    }

    if prompt.password_supported {
        let pw_input = TextInput::new(&state.widgets.password_edit)
            .placeholder(tr(lang, "gui.elevate.password_placeholder"))
            .label(tr(lang, "gui.elevate.password_label"))
            .secure()
            .width(None)
            .disabled(prompt.submitting)
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.password_edit)
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SubmitPasswordElevation);
            })
            .build(k)
            .key("elevation-password-input");
        content = content.child(pw_input);
    } else {
        content = content.child(
            text(tr(lang, "modal.elevate_no_pwd_note"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    if let Some(err) = &prompt.error {
        let err_msg = format!(
            "{err} ({} {})",
            tr(lang, "gui.elevate.attempt"),
            prompt.attempts
        );
        content = content.child(
            row()
                .key("elevation-error")
                .role("alert")
                .label(err_msg.clone())
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.danger.bg)
                .border(1.0, k.c.danger.border)
                .child(
                    text(err_msg)
                        .font(k.ty.small)
                        .color(k.c.danger.fg)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    let mut btn_row = row().w_full().gap(8.0).justify_end();
    btn_row = btn_row.child(
        Button::new(tr(lang, "modal.btn_cancel"))
            .variant(ButtonVariant::Ghost)
            .disabled(prompt.submitting)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CancelElevation);
            })
            .build(k)
            .key("elevation-cancel"),
    );

    btn_row = btn_row.child(
        Button::new(tr(lang, "gui.elevate.btn_native_prompt"))
            .variant(ButtonVariant::Outline)
            .disabled(prompt.submitting)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SubmitNativeElevation);
            })
            .build(k)
            .key("elevation-native-prompt"),
    );

    if prompt.password_supported {
        btn_row = btn_row.child(
            Button::new(if prompt.submitting {
                tr(lang, "modal.elevate_authenticating")
            } else {
                tr(lang, "gui.elevate.btn_unlock_run")
            })
            .variant(if prompt.submitting {
                ButtonVariant::Loading
            } else {
                ButtonVariant::Submit
            })
            .disabled(prompt.submitting)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SubmitPasswordElevation);
            })
            .build(k)
            .key("elevation-submit-password"),
        );
    }

    let body = col()
        .key("elevation-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(10.0)
        .child(
            col()
                .key("elevation-modal-scroll")
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(content)
                .scroll_bar(k),
        )
        .child(btn_row);

    Dialog::new("elevation", tr(lang, "gui.elevate.title"))
        .open(true)
        .description(tr(lang, "gui.elevate.subtitle"))
        .width(520.0)
        .fit()
        .close_disabled(prompt.submitting)
        .close_button(false)
        .on_close(|s: &mut S| {
            s.gui_mut().widgets.clear_password();
            s.gui_mut().cancel_elevation_prompt();
        })
        .child(body)
        .build(k, layer);
}

pub(crate) fn build_palette_entries(lang: Language) -> Vec<CommandPaletteEntry> {
    let nav_cat = tr(lang, "gui.palette.cat_navigation").to_string();
    let recipe_cat = tr(lang, "gui.palette.cat_recipes").to_string();
    let act_cat = tr(lang, "gui.palette.cat_actions").to_string();
    let app_cat = tr(lang, "gui.palette.cat_appearance").to_string();
    let theme_cat = tr(lang, "gui.palette.cat_themes").to_string();
    let help_cat = tr(lang, "gui.palette.cat_help").to_string();
    let mod_prefix = if cfg!(target_os = "macos") {
        "Cmd"
    } else {
        "Ctrl"
    };

    let mut entries: Vec<CommandPaletteEntry> = GuiSection::ALL
        .iter()
        .map(|&section| {
            let label = tr(lang, section.i18n_key()).to_string();
            let shortcut = match section {
                GuiSection::Recovery => Some(format!("{mod_prefix}+Shift+R")),
                GuiSection::Settings => Some(format!("{mod_prefix}+,")),
                _ => section
                    .shortcut_digit()
                    .map(|digit| format!("{mod_prefix}+{digit}")),
            };
            CommandPaletteEntry {
                id: format!("nav:{}", section.nav_key()),
                label,
                category: nav_cat.clone(),
                shortcut,
                action: CommandPaletteAction::Navigate(section),
            }
        })
        .collect();

    entries.extend([
        CommandPaletteEntry {
            id: "nav:sub-orphans".to_string(),
            label: tr(lang, "gui.palette.sub_orphans").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::Orphans),
        },
        CommandPaletteEntry {
            id: "nav:sub-ai-models".to_string(),
            label: tr(lang, "gui.palette.sub_ai_models").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::AiModels),
        },
        CommandPaletteEntry {
            id: "nav:sub-agent-storage".to_string(),
            label: tr(lang, "gui.palette.sub_agent_storage").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::AgentStorage),
        },
        CommandPaletteEntry {
            id: "nav:sub-git-hygiene".to_string(),
            label: tr(lang, "gui.palette.sub_git_hygiene").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::GitHygiene),
        },
        CommandPaletteEntry {
            id: "nav:sub-cow-vault".to_string(),
            label: tr(lang, "gui.palette.sub_cow_vault").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::CowVault),
        },
        CommandPaletteEntry {
            id: "nav:sub-boot-profile".to_string(),
            label: tr(lang, "gui.palette.sub_boot_profile").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::BootProfile),
        },
        CommandPaletteEntry {
            id: "nav:sub-permissions".to_string(),
            label: tr(lang, "gui.palette.sub_permissions").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::Permissions),
        },
        CommandPaletteEntry {
            id: "nav:sub-persistence".to_string(),
            label: tr(lang, "gui.palette.sub_persistence").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::Persistence),
        },
        CommandPaletteEntry {
            id: "nav:sub-secrets".to_string(),
            label: tr(lang, "gui.palette.sub_secrets").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::Secrets),
        },
        CommandPaletteEntry {
            id: "nav:sub-duplicates".to_string(),
            label: tr(lang, "gui.palette.sub_duplicates").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::Duplicates),
        },
        CommandPaletteEntry {
            id: "nav:sub-large-old".to_string(),
            label: tr(lang, "gui.palette.sub_large_old").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateSubView(CommandPaletteDeepLink::LargeOld),
        },
        CommandPaletteEntry {
            id: "nav:sub-agent-usage".to_string(),
            label: tr(lang, "agents.tab_usage_cost").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV12SubView(
                CommandPaletteV12DeepLink::AgentUsageCost,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-mcp-security".to_string(),
            label: tr(lang, "agents.tab_mcp_security").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV12SubView(
                CommandPaletteV12DeepLink::McpSecurity,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-flight-recorder".to_string(),
            label: tr(lang, "agents.tab_flight_recorder").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV12SubView(
                CommandPaletteV12DeepLink::FlightRecorder,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-signed-proposals".to_string(),
            label: tr(lang, "agents.tab_proposals").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV12SubView(
                CommandPaletteV12DeepLink::SignedProposals,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-causal-forensics".to_string(),
            label: tr(lang, "forensics.tab_label").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV12SubView(
                CommandPaletteV12DeepLink::CausalForensics,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-system-helper".to_string(),
            label: tr(lang, "helper.tab_label").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV12SubView(
                CommandPaletteV12DeepLink::SystemHelper,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-datasets".to_string(),
            label: tr(lang, "datasets.title").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV13SubView(
                CommandPaletteV13DeepLink::SettingsDatasets,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-network-tm".to_string(),
            label: tr(lang, "net_tm.title").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV13SubView(
                CommandPaletteV13DeepLink::NetworkTimeMachine,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-triggers".to_string(),
            label: tr(lang, "triggers.title").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV13SubView(
                CommandPaletteV13DeepLink::TriggerRules,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-quarantine".to_string(),
            label: tr(lang, "quarantine.title").to_string(),
            category: nav_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::NavigateV13SubView(
                CommandPaletteV13DeepLink::QuarantineVault,
            ),
        },
        CommandPaletteEntry {
            id: "nav:sub-homelab-fleet".to_string(),
            label: tr(lang, "gui_m.fleet.title").to_string(),
            category: nav_cat,
            shortcut: None,
            action: CommandPaletteAction::NavigateV13SubView(
                CommandPaletteV13DeepLink::HomelabFleet,
            ),
        },
    ]);
    for recipe in crate::state::GuiGuidedRecipe::ALL {
        entries.push(CommandPaletteEntry {
            id: format!("recipe:{}", recipe.slug()),
            label: tr(lang, recipe.title_i18n_key()).to_string(),
            category: recipe_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::RunGuidedRecipe(recipe),
        });
    }
    entries.extend([
        CommandPaletteEntry {
            id: "act:refresh".to_string(),
            label: tr(lang, "jobs.refresh").to_string(),
            category: act_cat.clone(),
            shortcut: Some(format!("{mod_prefix}+R")),
            action: CommandPaletteAction::RefreshCurrentSection,
        },
        CommandPaletteEntry {
            id: "act:screen-clean".to_string(),
            label: tr(lang, "tray.popover.screen_clean_btn").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::StartScreenClean,
        },
        CommandPaletteEntry {
            id: "act:net-silent-mode".to_string(),
            label: tr(lang, "anomalies.silent_mode_toggle").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::ToggleNetworkSilentMode,
        },
        CommandPaletteEntry {
            id: "act:evaluate-triggers".to_string(),
            label: tr(lang, "triggers.evaluate_btn").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::EvaluateTriggersNow,
        },
        CommandPaletteEntry {
            id: "act:smart-care".to_string(),
            label: tr(lang, "gui.palette.run_smart_care").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SmartCareScan,
        },
        CommandPaletteEntry {
            id: "act:clean-safe".to_string(),
            label: tr(lang, "gui.palette.clean_safe").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::CleanSafeItems,
        },
        CommandPaletteEntry {
            id: "act:empty-trash".to_string(),
            label: tr(lang, "gui.palette.empty_trash").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::EmptyTrash,
        },
        CommandPaletteEntry {
            id: "act:dev-sweep-toggle".to_string(),
            label: tr(lang, "hygiene.palette_toggle").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::ToggleDevCacheSweepSchedule,
        },
        CommandPaletteEntry {
            id: "act:dev-sweep-run".to_string(),
            label: tr(lang, "hygiene.palette_run").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::RunDevCacheSweepNow,
        },
        CommandPaletteEntry {
            id: "act:dev-sweep-dry".to_string(),
            label: tr(lang, "hygiene.palette_dry").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::DryRunDevCacheSweep,
        },
        CommandPaletteEntry {
            id: "act:toggle-dry-run".to_string(),
            label: tr(lang, "gui.palette.toggle_dry_run").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::ToggleDryRunMode,
        },
        CommandPaletteEntry {
            id: "act:snapshot".to_string(),
            label: tr(lang, "gui.radar.take_snapshot").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::TakeJunkSnapshot,
        },
        CommandPaletteEntry {
            id: "act:jobs".to_string(),
            label: tr(lang, "gui.palette.open_jobs").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::OpenJobsDrawer,
        },
        CommandPaletteEntry {
            id: "act:export".to_string(),
            label: tr(lang, "gui.palette.export_report").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::ExportCleanReport,
        },
        CommandPaletteEntry {
            id: "act:updates".to_string(),
            label: tr(lang, "gui.palette.check_updates").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::CheckForUpdates,
        },
        CommandPaletteEntry {
            id: "act:bandwidth".to_string(),
            label: tr(lang, "telemetry.bandwidth.title").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SampleProcessBandwidth,
        },
        CommandPaletteEntry {
            id: "act:sensors".to_string(),
            label: tr(lang, "telemetry.sensors.title").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SampleDeepSensors,
        },
        CommandPaletteEntry {
            id: "act:boot".to_string(),
            label: tr(lang, "telemetry.boot.title").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::ProfileBootTime,
        },
        CommandPaletteEntry {
            id: "app:theme".to_string(),
            label: tr(lang, "palette.cycle_theme").to_string(),
            category: app_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::CycleTheme,
        },
        CommandPaletteEntry {
            id: "app:lang".to_string(),
            label: tr(lang, "palette.toggle_lang").to_string(),
            category: app_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::ToggleLanguage,
        },
        CommandPaletteEntry {
            id: "app:ui-mode".to_string(),
            label: tr(lang, "gui.palette.toggle_ui_mode").to_string(),
            category: app_cat,
            shortcut: None,
            action: CommandPaletteAction::ToggleUiMode,
        },
        CommandPaletteEntry {
            id: "theme:studio-light".to_string(),
            label: tr(lang, "gui.palette.theme_studio_light").to_string(),
            category: theme_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::StudioLight),
        },
        CommandPaletteEntry {
            id: "theme:obsidian".to_string(),
            label: tr(lang, "gui.palette.theme_obsidian").to_string(),
            category: theme_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::Catppuccin),
        },
        CommandPaletteEntry {
            id: "theme:adaptive".to_string(),
            label: tr(lang, "gui.palette.theme_adaptive").to_string(),
            category: theme_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::Adaptive),
        },
        CommandPaletteEntry {
            id: "theme:tokyo".to_string(),
            label: tr(lang, "gui.palette.theme_tokyo").to_string(),
            category: theme_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::TokyoNight),
        },
        CommandPaletteEntry {
            id: "theme:gruvbox".to_string(),
            label: tr(lang, "gui.modal.theme_gruvbox").to_string(),
            category: theme_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::Gruvbox),
        },
        CommandPaletteEntry {
            id: "theme:dracula".to_string(),
            label: tr(lang, "gui.palette.theme_dracula").to_string(),
            category: theme_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::Dracula),
        },
        CommandPaletteEntry {
            id: "theme:nord".to_string(),
            label: tr(lang, "gui.palette.theme_nord").to_string(),
            category: theme_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::Nord),
        },
        CommandPaletteEntry {
            id: "theme:hc".to_string(),
            label: tr(lang, "gui.palette.theme_hc").to_string(),
            category: theme_cat,
            shortcut: None,
            action: CommandPaletteAction::SwitchTheme(ThemeKind::HighContrast),
        },
        CommandPaletteEntry {
            id: "help:shortcuts".to_string(),
            label: tr(lang, "gui.palette.open_shortcuts").to_string(),
            category: help_cat.clone(),
            shortcut: Some("?".to_string()),
            action: CommandPaletteAction::OpenShortcuts,
        },
        CommandPaletteEntry {
            id: "help:onboarding".to_string(),
            label: tr(lang, "gui.palette.open_onboarding").to_string(),
            category: help_cat,
            shortcut: None,
            action: CommandPaletteAction::OpenOnboarding,
        },
        CommandPaletteEntry {
            id: "security:lock_admin_session".to_string(),
            label: tr(lang, "elevation.session.lock_btn").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::ClearSessionElevationPassword,
        },
        CommandPaletteEntry {
            id: "act:worktree-reflink-dedupe".to_string(),
            label: tr(lang, "worktree.dedupe_btn").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::DeduplicateWorktreeReflinks,
        },
        CommandPaletteEntry {
            id: "act:helper-status".to_string(),
            label: tr(lang, "helper.refresh_btn").to_string(),
            category: act_cat,
            shortcut: None,
            action: CommandPaletteAction::RefreshHelperStatus,
        },
    ]);
    entries
}

fn fuzzy_match_score(query: &str, text: &str) -> Option<i32> {
    if query.is_empty() {
        return Some(0);
    }
    let hay = text.to_lowercase();
    if let Some(pos) = hay.find(query) {
        let boundary_bonus = if pos == 0 { 120 } else { 40 };
        return Some(1000 + boundary_bonus - (pos as i32));
    }
    let mut q_chars = query.chars().peekable();
    let mut score = 0i32;
    let mut consecutive = 0i32;
    let mut prev_sep = true;
    for ch in hay.chars() {
        if let Some(&qch) = q_chars.peek() {
            if ch == qch {
                q_chars.next();
                consecutive += 1;
                score += 10 + consecutive * 6 + if prev_sep { 12 } else { 0 };
            } else {
                consecutive = 0;
            }
        }
        prev_sep = !ch.is_alphanumeric();
    }
    q_chars.peek().is_none().then_some(score)
}

pub(crate) fn filtered_palette_entries(
    lang: Language,
    raw_query: &str,
) -> Vec<CommandPaletteEntry> {
    let query = raw_query.trim().to_lowercase();
    let all = build_palette_entries(lang);
    if query.is_empty() {
        return all;
    }
    let mut scored: Vec<(i32, usize, CommandPaletteEntry)> = all
        .into_iter()
        .enumerate()
        .filter_map(|(idx, e)| {
            let label_score = fuzzy_match_score(&query, &e.label).map(|s| s + 200);
            let cat_score = fuzzy_match_score(&query, &e.category);
            let id_score = fuzzy_match_score(&query, &e.id);
            let best = [label_score, cat_score, id_score]
                .into_iter()
                .flatten()
                .max()?;
            Some((best, idx, e))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, e)| e).collect()
}

fn shortcut_keycaps(shortcut: &str) -> Vec<String> {
    shortcut
        .split('+')
        .map(|part| match part.trim() {
            "Cmd" => "⌘".to_string(),
            "Shift" => "⇧".to_string(),
            "Alt" | "Option" => "⌥".to_string(),
            other => other.to_string(),
        })
        .collect()
}

fn mount_command_palette<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    if !state.command_palette.open {
        return;
    }
    let k = &theme.kit;
    let entries = filtered_palette_entries(lang, &state.command_palette.query);
    let active_idx = if entries.is_empty() {
        0
    } else {
        state
            .command_palette
            .active_index
            .min(entries.len().saturating_sub(1))
    };
    let active_action = entries.get(active_idx).map(|e| e.action.clone());

    let search_box = TextInput::new(&state.widgets.palette_edit)
        .placeholder(tr(lang, "gui.palette.placeholder"))
        .label(tr(lang, "nav.palette_btn"))
        .leading_icon(&glyphs::SEARCH)
        .width(None)
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.palette_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.palette_edit.text.clone();
            dispatch(s, tx, GuiAction::SetCommandPaletteQuery(q));
        })
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            if let Some(act) = active_action.clone() {
                dispatch(s, tx, GuiAction::ExecutePaletteAction(act));
            }
        })
        .build(k)
        .key("command-palette-input");

    let mut rows_col = col()
        .key("command-palette-list")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .max_h(340.0)
        .pr(12.0)
        .gap(4.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        });
    if entries.is_empty() {
        rows_col = rows_col.child(
            text(tr(lang, "gui.palette.no_results"))
                .font(k.ty.body)
                .color(k.c.text_muted),
        );
    } else {
        let mut last_category = String::new();
        for (idx, entry) in entries.into_iter().enumerate() {
            if entry.category != last_category {
                last_category = entry.category.clone();
                rows_col = rows_col.child(
                    text(entry.category.to_uppercase())
                        .font(theme.ty_overline)
                        .color(k.c.text_faint)
                        .px(4.0)
                        .pt(if idx == 0 { 0.0 } else { 4.0 })
                        .a11y_hidden(),
                );
            }
            let is_active = idx == active_idx;
            let act = entry.action.clone();
            let mut item_row = row()
                .key(format!("palette-row-{}", entry.id))
                .role("button")
                .label(format!("{} — {}", entry.label, entry.category))
                .w_full()
                .px(10.0)
                .py(7.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(if is_active {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(
                    1.0,
                    if is_active {
                        k.c.border_focus
                    } else {
                        k.c.border_muted
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExecutePaletteAction(act.clone()));
                })
                .child(
                    text(&entry.label)
                        .font(if is_active { k.ty.ui_medium } else { k.ty.body })
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(spacer());
            if let Some(sc) = &entry.shortcut {
                let caps = shortcut_keycaps(sc);
                item_row = item_row.child(Keybind::new(&caps).build(k));
            }
            rows_col = rows_col.child(item_row);
        }
    }

    let surface_fill = if theme.allows_glass() {
        theme.surface_glass
    } else {
        k.c.layer_01
    };
    let panel = col()
        .key("command-palette-modal")
        .role("dialog")
        .label(tr(lang, "nav.palette_btn"))
        .w_full()
        .max_w(580.0)
        .shrink()
        .min_h(0.0)
        .padding(16.0)
        .gap(10.0)
        .radius(k.radius.xl)
        .fill(surface_fill)
        .border(1.0, k.c.border_strong)
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text(tr(lang, "nav.palette_btn"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(Keybind::new(&["Esc"]).build(k)),
        )
        .child(search_box)
        .child(rows_col.scroll_bar_styled(modal_scroll_style(k)))
        .modal(true, |s: &mut S| {
            let gui = s.gui_mut();
            gui.command_palette.open = false;
            gui.command_palette.query.clear();
            gui.widgets.palette_edit.clear();
            gui.maybe_flush_pending_update_popup();
        })
        .modal_click_outside(true);

    let panel = if theme.allows_glass() {
        k.elevate(panel.backdrop_blur(18.0), &k.elevation.overlay)
    } else {
        panel
    };

    layer.push(
        el().key("palette-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .a11y_hidden(),
    );
    layer.push(
        col()
            .key("palette-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .padding(16.0)
            .center()
            .child(panel),
    );
}

fn shortcut_section_card(theme: &BroomieTheme, title: &str, items: Vec<(&str, Vec<&str>)>) -> El {
    let k = &theme.kit;
    let mut card = col()
        .grow(1.0)
        .min_w(0.0)
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            text(title.to_ascii_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
    for (desc, keys) in items {
        card = card.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(desc)
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0),
                )
                .child(Keybind::new(&keys).build(k)),
        );
    }
    card
}

fn mount_shortcuts_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    if !state.shortcuts_modal_open {
        return;
    }
    let k = &theme.kit;
    let mod_cap = if cfg!(target_os = "macos") {
        "⌘"
    } else {
        "Ctrl"
    };
    let alt_cap = if cfg!(target_os = "macos") {
        "⌥"
    } else {
        "Alt"
    };

    let left_col = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(10.0)
        .child(shortcut_section_card(
            theme,
            tr(lang, "gui.shortcuts.cat_nav"),
            vec![
                (tr(lang, "gui.shortcuts.hub_switch"), vec![mod_cap, "1..9"]),
                (tr(lang, "nav.section.settings"), vec![mod_cap, ","]),
                (tr(lang, "gui.shortcuts.palette"), vec![mod_cap, "K"]),
                (
                    tr(lang, "gui.shortcuts.inspector_toggle"),
                    vec![alt_cap, mod_cap, "I"],
                ),
            ],
        ))
        .child(shortcut_section_card(
            theme,
            tr(lang, "gui.shortcuts.cat_actions"),
            vec![
                (tr(lang, "gui.shortcuts.search_focus"), vec![mod_cap, "F"]),
                (tr(lang, "jobs.refresh"), vec![mod_cap, "R"]),
                (tr(lang, "nav.section.recovery"), vec![mod_cap, "⇧", "R"]),
            ],
        ));

    let right_col = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(10.0)
        .child(shortcut_section_card(
            theme,
            tr(lang, "gui.shortcuts.cat_list"),
            vec![
                (tr(lang, "gui.shortcuts.list_move"), vec!["J", "K"]),
                (tr(lang, "gui.shortcuts.list_toggle"), vec!["Space"]),
                (tr(lang, "gui.shortcuts.list_activate"), vec!["Enter"]),
                (tr(lang, "gui.shortcuts.disk_back"), vec!["Backspace"]),
            ],
        ))
        .child(shortcut_section_card(
            theme,
            tr(lang, "gui.shortcuts.cat_overlays"),
            vec![
                (tr(lang, "gui.shortcuts.help_toggle"), vec!["?"]),
                (tr(lang, "gui.shortcuts.dismiss"), vec!["Esc"]),
            ],
        ));

    let body = col()
        .key("shortcuts-cheatsheet-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            col()
                .key("shortcuts-cheatsheet-scroll")
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(left_col)
                        .child(right_col),
                )
                .scroll_bar(k),
        )
        .child(
            row().w_full().justify_end().child(
                Button::new(tr(lang, "impact.btn_dismiss"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseShortcutsModal);
                    })
                    .build(k)
                    .key("shortcuts-close-btn"),
            ),
        );

    Dialog::new("shortcuts", tr(lang, "gui.shortcuts.title"))
        .open(true)
        .description(tr(lang, "gui.shortcuts.subtitle"))
        .width(660.0)
        .fit()
        .on_close(|s: &mut S| {
            let gui = s.gui_mut();
            gui.shortcuts_modal_open = false;
            gui.maybe_flush_pending_update_popup();
        })
        .child(body)
        .build(k, layer);
}

fn mount_supported_agents_catalog_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    if !state.supported_agents_catalog_open {
        return;
    }
    let k = &theme.kit;
    let catalog_content =
        crate::views::agents::render_supported_agents_catalog_card(state, theme, lang, dispatch);
    let body = col()
        .key("agents-supported-catalog-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(
            col()
                .key("agents-supported-catalog-scroll")
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(catalog_content)
                .scroll_bar(k),
        )
        .child(
            row().w_full().justify_end().child(
                Button::new(tr(lang, "agents.supported_catalog_close"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseSupportedAgentsCatalog);
                    })
                    .build(k)
                    .key("agents-supported-catalog-close-btn"),
            ),
        );

    Dialog::new("agents-catalog", tr(lang, "agents.supported_catalog_title"))
        .open(true)
        .width(760.0)
        .fit()
        .on_close(|s: &mut S| {
            let gui = s.gui_mut();
            gui.supported_agents_catalog_open = false;
            gui.maybe_flush_pending_update_popup();
        })
        .child(body)
        .build(k, layer);
}

fn mount_onboarding_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    if !state.onboarding_open {
        return;
    }
    let k = &theme.kit;
    let step = state.onboarding_step.min(2);

    let mut step_pills = row().w_full().gap(6.0).center_y();
    for s_idx in 0u8..=2 {
        let active = step == s_idx;
        let done = s_idx < step;
        let pill = row()
            .key(format!("onboarding-step-pill-{s_idx}"))
            .role("button")
            .label(format!(
                "{} {}/3",
                tr(lang, "gui.onboarding.step_prefix"),
                s_idx + 1
            ))
            .px(10.0)
            .py(5.0)
            .radius(999.0)
            .fill(if active {
                k.c.bg_accent.alpha(0.16)
            } else if done {
                k.c.success.bg
            } else {
                k.c.layer_02
            })
            .border(
                1.0,
                if active {
                    k.c.bg_accent
                } else if done {
                    k.c.success.border
                } else {
                    k.c.border_muted
                },
            )
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetOnboardingStep(s_idx));
            })
            .child(
                text(format!(
                    "{} {}/3",
                    tr(lang, "gui.onboarding.step_prefix"),
                    s_idx + 1
                ))
                .font(if active {
                    k.ty.small_medium
                } else {
                    k.ty.small
                })
                .color(if active {
                    k.c.bg_accent
                } else if done {
                    k.c.success.fg
                } else {
                    k.c.text_muted
                }),
            );
        step_pills = step_pills.child(pill);
    }

    let step_body = match step {
        0 => {
            let is_trash = state.deletion_mode != DeletionMode::DryRun;
            let is_dry = state.deletion_mode == DeletionMode::DryRun;
            let active_persona = state.config.onboarding_persona;
            let mut persona_row = row()
                .key("onboarding-persona-row")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink();
            for persona in broomie_core::OnboardingPersona::ALL {
                let selected = active_persona == Some(persona);
                let (title_k, desc_k) = match persona {
                    broomie_core::OnboardingPersona::Developer => (
                        "gui.onboarding.persona_dev_title",
                        "gui.onboarding.persona_dev_desc",
                    ),
                    broomie_core::OnboardingPersona::AiOps => (
                        "gui.onboarding.persona_ai_title",
                        "gui.onboarding.persona_ai_desc",
                    ),
                    broomie_core::OnboardingPersona::Homelab => (
                        "gui.onboarding.persona_homelab_title",
                        "gui.onboarding.persona_homelab_desc",
                    ),
                    broomie_core::OnboardingPersona::Full => (
                        "gui.onboarding.persona_full_title",
                        "gui.onboarding.persona_full_desc",
                    ),
                };
                persona_row = persona_row.child(
                    col()
                        .key(format!("onboarding-persona-{}", persona.slug()))
                        .role("button")
                        .label(tr(lang, title_k))
                        .grow(1.0)
                        .shrink()
                        .min_w(120.0)
                        .padding(10.0)
                        .gap(4.0)
                        .radius(k.radius.md)
                        .fill(if selected { k.c.layer_02 } else { k.c.layer_01 })
                        .border(
                            if selected { 1.5 } else { 1.0 },
                            if selected {
                                k.c.bg_accent
                            } else {
                                k.c.border_muted
                            },
                        )
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetOnboardingPersona(persona));
                        })
                        .child(
                            text(tr(lang, title_k))
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        )
                        .child(
                            text(tr(lang, desc_k))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                );
            }
            col()
                .key("onboarding-step-0")
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .child(
                    text(tr(lang, "gui.onboarding.persona_heading"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "gui.onboarding.persona_subtitle"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(persona_row)
                .child(
                    text(tr(lang, "gui.onboarding.step1_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "gui.onboarding.step1_desc"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .child(
                            col()
                                .key("onboarding-mode-trash")
                                .role("button")
                                .label(tr(lang, "gui.onboarding.mode_trash_title"))
                                .grow(1.0)
                                .min_w(0.0)
                                .padding(12.0)
                                .gap(6.0)
                                .radius(k.radius.md)
                                .fill(if is_trash { k.c.layer_02 } else { k.c.layer_01 })
                                .border(
                                    if is_trash { 1.5 } else { 1.0 },
                                    if is_trash {
                                        k.c.bg_accent
                                    } else {
                                        k.c.border_muted
                                    },
                                )
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SetOnboardingDeletionMode(DeletionMode::Trash),
                                    );
                                })
                                .child(
                                    text(tr(lang, "gui.onboarding.mode_trash_title"))
                                        .font(k.ty.ui_medium)
                                        .color(k.c.text_base)
                                        .wrap()
                                        .w_full()
                                        .min_w(0.0),
                                )
                                .child(
                                    text(tr(lang, "gui.onboarding.mode_trash_desc"))
                                        .font(k.ty.small)
                                        .color(k.c.text_muted)
                                        .wrap(),
                                ),
                        )
                        .child(
                            col()
                                .key("onboarding-mode-dryrun")
                                .role("button")
                                .label(tr(lang, "gui.onboarding.mode_dry_title"))
                                .grow(1.0)
                                .min_w(0.0)
                                .padding(12.0)
                                .gap(6.0)
                                .radius(k.radius.md)
                                .fill(if is_dry { k.c.layer_02 } else { k.c.layer_01 })
                                .border(
                                    if is_dry { 1.5 } else { 1.0 },
                                    if is_dry {
                                        k.c.bg_accent
                                    } else {
                                        k.c.border_muted
                                    },
                                )
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SetOnboardingDeletionMode(DeletionMode::DryRun),
                                    );
                                })
                                .child(
                                    text(tr(lang, "gui.onboarding.mode_dry_title"))
                                        .font(k.ty.ui_medium)
                                        .color(k.c.text_base)
                                        .wrap()
                                        .w_full()
                                        .min_w(0.0),
                                )
                                .child(
                                    text(tr(lang, "gui.onboarding.mode_dry_desc"))
                                        .font(k.ty.small)
                                        .color(k.c.text_muted)
                                        .wrap(),
                                ),
                        ),
                )
        }
        1 => {
            let mut perm_box = col()
                .key("onboarding-step-1")
                .w_full()
                .gap(8.0)
                .child(
                    text(tr(lang, "gui.onboarding.step2_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(
                    text(tr(lang, "gui.onboarding.step2_desc"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
            if matches!(state.profile.os, OsKind::MacOs { .. }) {
                for entry in state.permissions_snapshot.entries.iter().filter(|e| {
                    matches!(
                        e.id,
                        PermissionId::FullDiskAccess
                            | PermissionId::AppManagement
                            | PermissionId::UserFolders
                    )
                }) {
                    let pid = entry.id;
                    let granted = matches!(entry.status, PermissionStatus::Granted);
                    perm_box = perm_box.child(
                        row()
                            .w_full()
                            .padding(10.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.sm)
                            .fill(k.c.layer_02)
                            .border(1.0, k.c.border_muted)
                            .child(
                                text(broomie_i18n::permission_title(lang, pid))
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .grow(1.0),
                            )
                            .child(if granted {
                                status_pill(
                                    theme,
                                    tr(lang, "gui.modal.granted"),
                                    k.c.success.fg,
                                    k.c.success.bg,
                                    k.c.success.border,
                                )
                            } else {
                                Button::new(tr(lang, "gui.modal.grant"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::GrantPermission(pid));
                                    })
                                    .build(k)
                                    .key(format!("onboarding-grant-{}", pid.key_slug()))
                            }),
                    );
                }
            } else {
                perm_box = perm_box.child(status_pill(
                    theme,
                    tr(lang, "gui.onboarding.step2_native_ok"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ));
            }
            perm_box
        }
        _ => col()
            .key("onboarding-step-2")
            .w_full()
            .gap(10.0)
            .child(
                text(tr(lang, "gui.onboarding.step3_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(
                text(tr(lang, "gui.onboarding.step3_desc"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            )
            .child(
                col()
                    .w_full()
                    .gap(8.0)
                    .child(
                        col()
                            .key("onboarding-feature-basket")
                            .w_full()
                            .padding(10.0)
                            .gap(4.0)
                            .radius(k.radius.sm)
                            .fill(k.c.layer_02)
                            .border(1.0, k.c.border_muted)
                            .child(
                                text(tr(lang, "gui.onboarding.basket_title"))
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base),
                            )
                            .child(
                                text(tr(lang, "gui.onboarding.basket_desc"))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap(),
                            ),
                    )
                    .child(
                        col()
                            .key("onboarding-feature-vault-undo")
                            .w_full()
                            .padding(10.0)
                            .gap(4.0)
                            .radius(k.radius.sm)
                            .fill(k.c.layer_02)
                            .border(1.0, k.c.border_muted)
                            .child(
                                text(tr(lang, "gui.onboarding.vault_undo_title"))
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base),
                            )
                            .child(
                                text(tr(lang, "gui.onboarding.vault_undo_desc"))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap(),
                            ),
                    )
                    .child(
                        col()
                            .key("onboarding-feature-dev-permanent")
                            .w_full()
                            .padding(10.0)
                            .gap(4.0)
                            .radius(k.radius.sm)
                            .fill(k.c.layer_02)
                            .border(1.0, k.c.border_muted)
                            .child(
                                text(tr(lang, "gui.onboarding.dev_permanent_title"))
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base),
                            )
                            .child(
                                text(tr(lang, "gui.onboarding.dev_permanent_desc"))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap(),
                            ),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .child(
                        Button::new(tr(lang, "gui.onboarding.btn_run_scan"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Regular)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CompleteOnboarding);
                                dispatch(s, tx, GuiAction::Navigate(GuiSection::Dashboard));
                                dispatch(s, tx, GuiAction::SmartCareScan);
                            })
                            .build(k)
                            .key("onboarding-run-scan-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "gui.onboarding.btn_finish"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CompleteOnboarding);
                            })
                            .build(k)
                            .key("onboarding-finish-btn"),
                    ),
            ),
    };

    let mut footer = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            Button::new(tr(lang, "gui.onboarding.btn_skip"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SkipOnboarding);
                })
                .build(k)
                .key("onboarding-skip-btn"),
        )
        .child(spacer());

    if step > 0 {
        footer = footer.child(
            Button::new(tr(lang, "gui.onboarding.btn_back"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOnboardingStep(step - 1));
                })
                .build(k)
                .key("onboarding-back-btn"),
        );
    }
    if step < 2 {
        footer = footer.child(
            Button::new(tr(lang, "gui.onboarding.btn_next"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOnboardingStep(step + 1));
                })
                .build(k)
                .key("onboarding-next-btn"),
        );
    }

    let body = col()
        .key("onboarding-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(14.0)
        .child(step_pills)
        .child(
            col()
                .key("onboarding-modal-scroll")
                .w_full()
                .min_w(0.0)
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(step_body)
                .scroll_bar(k),
        )
        .child(footer);

    let (dm_radius, dm_padding, dm_title) = k
        .metrics
        .dialog
        .map(|m| (m.radius.max(0.0), m.padding.max(0.0), m.title))
        .unwrap_or((k.radius.md, 16.0, None));
    let title_text = tr(lang, "gui.onboarding.title");
    let title_font = dm_title.unwrap_or_else(|| k.ty.ui_medium.lh(16.0));
    let close_label = tr(lang, "gui.modal.btn_close");
    let dismiss = IconButton::new(k.glyph.close)
        .variant(IconButtonVariant::Ghost)
        .control_size(ControlSize::Regular)
        .label(close_label)
        .build(k)
        .key("close")
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SkipOnboarding);
        })
        .size(20.0, 20.0)
        .mt(-2.0)
        .mr(-2.0);
    let header = row()
        .key("header")
        .w_full()
        .padding(dm_padding)
        .items_start()
        .child(
            col().grow(1.0).shrink().gap(4.0).child(
                text(title_text)
                    .font(title_font)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            ),
        )
        .child(dismiss);
    let dialog_body = col().key("body").w_full().shrink().min_h(0.0).child(body);
    let mut panel = col()
        .key("onboarding-dialog")
        .role("dialog")
        .label(title_text)
        .w_full()
        .max_w(600.0)
        .shrink()
        .min_h(0.0)
        .radius(dm_radius)
        .fill(k.c.layer_01)
        .child(header)
        .child(dialog_body)
        .token_motion(k.motion.overlay);
    if theme.allows_glass() {
        panel = k.elevate(panel, &k.elevation.overlay);
    } else {
        panel = panel.border(1.0, k.c.border_strong);
    }
    let panel = panel.modal_tx(true, move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::SkipOnboarding);
    });
    layer.push(
        el().key("onboarding-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .token_motion(k.motion.overlay)
            .a11y_hidden(),
    );
    layer.push(
        col()
            .key("onboarding-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .padding(16.0)
            .center()
            .child(panel),
    );
}

fn mount_jobs_drawer<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    if !state.jobs_drawer_open {
        return;
    }
    let k = &theme.kit;

    let mut body = col()
        .key("jobs-drawer-modal")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(10.0);

    let mode_text = format_runtime_mode_badge_localized(lang, &state.runtime_info.mode);
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(status_pill(
                theme,
                mode_text,
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .child(
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshDaemonJobs);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "jobs.stop_daemon"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(state.daemon_status.is_none())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestStopDaemon);
                    })
                    .build(k),
            ),
    );

    if let Some(ds) = &state.daemon_status {
        body = body.child(
            col()
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(kv_row(
                    theme,
                    tr(lang, "jobs.pid"),
                    ds.pid.to_string(),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "jobs.uptime"),
                    format_elapsed_secs_localized(lang, ds.uptime_secs),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "jobs.active_commands"),
                    format_number(lang, ds.active_commands),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "jobs.active_count"),
                    format_number(lang, ds.active_jobs),
                    true,
                )),
        );
    } else {
        body = body.child(
            text(tr(lang, "jobs.daemon_offline"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    let visible_tasks = state.visible_running_tasks();
    let now_ms = now_epoch_ms();
    let mut jobs_list = col().w_full().min_w(0.0).gap(8.0);

    if visible_tasks.is_empty() && state.background_jobs.is_empty() {
        jobs_list = jobs_list.child(
            text(tr(lang, "jobs.empty"))
                .key("jobs-drawer-empty")
                .font(k.ty.body)
                .color(k.c.text_muted),
        );
    } else {
        if !visible_tasks.is_empty() {
            jobs_list = jobs_list.child(
                row()
                    .key("jobs-active-tasks-header")
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(tr(lang, "jobs.active_tasks_title"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(neutral_badge(theme, visible_tasks.len().to_string())),
            );
            for task in visible_tasks {
                let slot = task.slot;
                let slug = slot.key_slug();
                let title = if task.total_steps > 1 {
                    slot.default_label(lang)
                } else {
                    task.label.as_str()
                };
                let elapsed = format_elapsed_secs_localized(
                    lang,
                    now_ms.saturating_sub(task.started_at_ms) / 1000,
                );
                let step_part = if task.total_steps > 1 {
                    format!(
                        "{} {}/{} • ",
                        tr(lang, "jobs.step_fmt"),
                        (task.completed_steps + 1).min(task.total_steps),
                        task.total_steps
                    )
                } else {
                    String::new()
                };
                let meta = format!(
                    "{} • {elapsed} • {step_part}{}",
                    tr(lang, "jobs.status_running"),
                    task.detail
                );
                let mut left = col()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .gap(4.0)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .flex_wrap()
                            .child(
                                text(title)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(status_pill(
                                theme,
                                tr(lang, "jobs.status_running"),
                                k.c.success.fg,
                                k.c.success.bg,
                                k.c.success.border,
                            )),
                    )
                    .child(
                        text(meta)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    );
                if let Some(frac) = task.progress_fraction {
                    left = left.child(
                        Progress::new(Some(frac.clamp(0.0, 1.0)))
                            .show_value()
                            .build(k),
                    );
                }
                let task_row = row()
                    .key(format!("running-task-{slug}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(left)
                    .child(
                        Button::new(tr(lang, "jobs.cancel_task"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CancelRunningTask(slot));
                            })
                            .build(k)
                            .key(format!("running-task-cancel-{slug}")),
                    );
                jobs_list = jobs_list.child(task_row);
            }
        }

        if !state.background_jobs.is_empty() {
            jobs_list = jobs_list.child(
                row()
                    .key("jobs-daemon-jobs-header")
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(tr(lang, "jobs.daemon_jobs_title"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(neutral_badge(
                        theme,
                        state.background_jobs.len().to_string(),
                    )),
            );
            for job in &state.background_jobs {
                let jid_attach = job.job_id.clone();
                let jid_cancel = job.job_id.clone();
                let state_key = match job.state {
                    BackgroundJobState::Running => "jobs.status_running",
                    BackgroundJobState::Completed => "jobs.status_completed",
                    BackgroundJobState::Failed => "jobs.status_failed",
                    BackgroundJobState::Cancelled => "jobs.status_cancelled",
                };
                let mut job_row = row()
                    .key(format!("job-row-{}", job.job_id))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(2.0)
                            .child(text(&job.label).font(k.ty.ui_medium).color(k.c.text_base))
                            .child(
                                text(format!(
                                    "{} • {} {}",
                                    tr(lang, state_key),
                                    job.event_count,
                                    tr(lang, "jobs.events_suffix")
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            ),
                    );
                if job.state == BackgroundJobState::Running {
                    job_row = job_row
                        .child(
                            Button::new(tr(lang, "jobs.attach"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::AttachBackgroundJob(jid_attach.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "jobs.cancel"))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CancelBackgroundJob(jid_cancel.clone()),
                                    );
                                })
                                .build(k),
                        );
                }
                jobs_list = jobs_list.child(job_row);
            }
        }
    }

    body = body.child(
        col()
            .key("jobs-drawer-scroll")
            .w_full()
            .min_w(0.0)
            .shrink()
            .min_h(0.0)
            .max_h(360.0)
            .pr(12.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(jobs_list)
            .scroll_bar_styled(modal_scroll_style(k)),
    );

    body = body.child(
        row().w_full().justify_end().child(
            Button::new(tr(lang, "gui.modal.btn_close"))
                .variant(ButtonVariant::Ghost)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseJobsDrawer);
                })
                .build(k),
        ),
    );

    Dialog::new("jobs-drawer", tr(lang, "jobs.title"))
        .open(true)
        .description(tr(lang, "jobs.subtitle"))
        .width(560.0)
        .fit()
        .on_close(|s: &mut S| {
            let gui = s.gui_mut();
            gui.jobs_drawer_open = false;
            gui.maybe_flush_pending_update_popup();
        })
        .child(body)
        .build(k, layer);
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use rune::{Env, Runtime};

    use crate::state::{RunningTaskInfo, TaskSlot, now_epoch_ms};
    use broomie_core::{
        BackendMode, BackgroundJobInfo, BackgroundJobState, CoreBackend, DaemonStatusInfo,
        Language, MockCoreBackend,
    };

    #[test]
    fn jobs_drawer_displays_running_tasks_updates_pills_and_cancels_task() -> Result<(), String> {
        let backend = MockCoreBackend::new();
        let mut state = crate::GuiState::new(backend.profile(), backend.config());
        state.runtime_info.mode = BackendMode::Daemon {
            pid: 4321,
            uptime_secs: 90,
            active_jobs: 0,
            persistent: false,
            socket_path: "/tmp/broomie-test.sock".to_string(),
        };
        state.daemon_status = Some(DaemonStatusInfo {
            pid: 4321,
            binary_version: "0.5.0".to_string(),
            build_id: "test-build".to_string(),
            protocol_version: 2,
            uptime_secs: 90,
            persistent: false,
            idle_timeout_secs: Some(300),
            connected_clients: 1,
            active_commands: 1,
            active_jobs: 0,
            total_jobs: 0,
            sentinel_embedded: false,
            socket_path: "/tmp/broomie-test.sock".to_string(),
            warm_telemetry_ready: true,
        });
        state.running_tasks = vec![
            RunningTaskInfo {
                slot: TaskSlot::MonitorTick,
                label: "Live Telemetry Poll".to_string(),
                detail: "Monitor -> SampleResources".to_string(),
                total_steps: 1,
                completed_steps: 0,
                started_at_ms: now_epoch_ms(),
                progress_fraction: None,
            },
            RunningTaskInfo {
                slot: TaskSlot::CleanerScan,
                label: "Cleaner & Privacy Scan".to_string(),
                detail: "Cleaner / Developer Cleanup -> ScanCleaners".to_string(),
                total_steps: 7,
                completed_steps: 1,
                started_at_ms: now_epoch_ms().saturating_sub(4_000),
                progress_fraction: Some(0.25),
            },
        ];
        state.active_slot_count = 1;
        state.busy = true;
        state.jobs_drawer_open = true;

        let mut rt = Runtime::new(state, crate::view_gui, (1280.0, 900.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.frame(0.05);

        assert_eq!(rt.state.active_jobs_and_tasks_count(), 1);
        assert!(rt.find("jobs-drawer-modal").is_some());
        assert!(rt.find("jobs-drawer-empty").is_none());
        assert!(rt.find("running-task-cleaner-scan").is_some());
        assert!(rt.find("running-task-monitor-tick").is_none());

        let elements = rt.elements();
        let pill = elements
            .iter()
            .find(|el| el.key.as_deref() == Some("runtime-mode-pill"))
            .ok_or_else(|| "missing runtime-mode-pill".to_string())?;
        assert_eq!(
            pill.label.as_deref(),
            Some("Daemon • PID 4321 · 1 running"),
            "sidebar daemon pill must show 1 running task (excluding MonitorTick)"
        );

        let jobs_btn = elements
            .iter()
            .find(|el| el.key.as_deref() == Some("action-jobs-drawer"))
            .ok_or_else(|| "missing action-jobs-drawer".to_string())?;
        let jobs_btn_texts: Vec<&str> = elements
            .iter()
            .filter(|el| el.path.starts_with(&jobs_btn.path))
            .filter_map(|el| el.text.as_deref())
            .collect();
        assert!(
            jobs_btn_texts.iter().any(|t| t.contains("(1)")),
            "header Jobs button should show (1), got {jobs_btn_texts:?}"
        );

        // Adding a running daemon background job combines both counts accurately.
        rt.update(|s, _tx| {
            s.background_jobs.push(BackgroundJobInfo {
                job_id: "job-disk-42".to_string(),
                label: "ScanDisk /home".to_string(),
                state: BackgroundJobState::Running,
                started_at: Utc::now(),
                finished_at: None,
                event_count: 12,
                error: None,
                dedup_key: None,
            });
        });
        rt.frame(0.0);
        assert_eq!(rt.state.active_jobs_and_tasks_count(), 2);
        assert!(rt.find("running-task-cleaner-scan").is_some());
        assert!(rt.find("job-row-job-disk-42").is_some());

        // Clicking Cancel on the running task cancels/removes it cleanly.
        let (cx, cy) = rt
            .find("running-task-cancel-cleaner-scan")
            .ok_or_else(|| "missing running-task-cancel-cleaner-scan".to_string())?;
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.0);
        assert!(
            rt.state
                .running_tasks
                .iter()
                .all(|t| t.slot != TaskSlot::CleanerScan),
            "CleanerScan task should be removed after clicking Cancel"
        );
        assert!(rt.find("running-task-cleaner-scan").is_none());
        assert_eq!(rt.state.active_jobs_and_tasks_count(), 1);
        assert!(rt.find("job-row-job-disk-42").is_some());

        // Clearing daemon job too brings back empty placeholder, even if MonitorTick remains.
        rt.update(|s, _tx| {
            s.background_jobs.clear();
            s.config.lang = Language::Vi;
        });
        rt.frame(0.0);
        assert_eq!(rt.state.active_jobs_and_tasks_count(), 0);
        assert!(rt.find("jobs-drawer-empty").is_some());
        Ok(())
    }
}
