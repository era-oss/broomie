//! Global overlay modals: ConfirmModal, ElevationModal, CommandPalette, BackgroundJobsDrawer,
//! and Linux in-window PopupMenu / FieldMenu fallbacks.

use broomie_core::{BackgroundJobState, DeletionMode, Language};
use broomie_i18n::tr;
use rune::{
    El, FieldMenuRequest, PopupEntry, PopupMenuRequest, ScrollSpec, Tx, col, el, row, spacer, text,
};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Dialog, Menu, MenuItem, Progress, ScrollBar,
    TextInput, glyphs,
};

use crate::components::inspector::{
    callout_banner, copyable_command_box, kv_row, neutral_badge, status_pill,
};
use crate::components::markdown::render_markdown_compact;
use crate::state::{
    CommandPaletteAction, CommandPaletteEntry, GuiAction, GuiConfirmAction, GuiSection, GuiState,
    format_bytes, format_deletion_mode, format_elapsed_secs, format_remnant_kind,
    format_runtime_mode_badge, now_epoch_ms,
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
    menus: OverlayMenuState<'_, S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    mount_confirm_modal(state, theme, lang, layer, dispatch);
    mount_elevation_modal(state, theme, lang, layer, dispatch);
    mount_command_palette(state, theme, lang, layer, dispatch);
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

fn mount_confirm_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    let Some(modal) = &state.confirm_modal else {
        return;
    };
    let k = &theme.kit;

    let mut body = col()
        .key("confirm-modal")
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(12.0);

    let show_destructive_mode_banner = modal.is_danger
        && (modal.mode.is_none()
            || matches!(
                modal.mode,
                Some(DeletionMode::Permanent | DeletionMode::Shred)
            ));
    if show_destructive_mode_banner {
        let warning_key = if modal.mode == Some(DeletionMode::Shred) {
            "delete_mode.shred_warning"
        } else {
            "delete_mode.danger_warning"
        };
        body = body.child(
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
    }

    let is_uninstall_review = matches!(modal.action, GuiConfirmAction::UninstallApp { .. })
        && state.uninstall_review.is_some();

    if let (GuiConfirmAction::UninstallApp { remnants_only, .. }, Some(review)) =
        (&modal.action, &state.uninstall_review)
    {
        if review.is_system_app {
            let reason_suffix = review
                .system_app_reason
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            body = body.child(callout_banner(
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
            body = body.child(callout_banner(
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
                .map(format_bytes)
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
                    .child(neutral_badge(theme, format!("{:?}", review.app.source))),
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
        body = body.child(app_card);

        let (selected_cnt, selected_bytes) = review.selected_leftover_totals();
        let total_leftovers = review.leftovers.len();
        let all_selected = total_leftovers > 0 && selected_cnt == total_leftovers;

        let mut leftovers_box = col()
            .key("confirm-uninstall-leftovers")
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
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(format!(
                            "{} ({selected_cnt}/{total_leftovers} · {})",
                            tr(lang, "gui.apps.uninstall_leftovers_header"),
                            format_bytes(selected_bytes),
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
                .gap(4.0)
                .max_h(210.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .scroll_bar(k);
            for (idx, choice) in review.leftovers.iter().enumerate() {
                let mut meta_row = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(4.0)
                    .center_y()
                    .flex_wrap()
                    .child(neutral_badge(
                        theme,
                        format_remnant_kind(choice.remnant.kind),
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
                let size_str = format_bytes(choice.remnant.size_bytes);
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
            leftovers_box = leftovers_box.child(list_col);
        }
        body = body.child(leftovers_box);
    }

    if !is_uninstall_review {
        body = body.child(
            text(&modal.message)
                .font(k.ty.body)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        );
    }

    let update_changelog_notes = if matches!(modal.action, GuiConfirmAction::ApplyUpdate) {
        state
            .update_check
            .as_ref()
            .and_then(|u| u.notes_excerpt.as_deref())
            .map(str::trim)
            .filter(|n| !n.is_empty())
    } else {
        None
    };
    if let Some(notes) = update_changelog_notes {
        body = body.child(
            col()
                .key("confirm-update-changelog")
                .w_full()
                .min_w(0.0)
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
                        .w_full()
                        .min_w(0.0)
                        .max_h(220.0)
                        .scroll(ScrollSpec {
                            stick_bottom: false,
                        })
                        .scroll_bar(k)
                        .child(render_markdown_compact(
                            theme,
                            "confirm-update-changelog-md",
                            notes,
                        )),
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
        body = body.child(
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
                .child(copyable_command_box(
                    theme,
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

    if modal.item_count > 0 || modal.total_bytes > 0 || modal.mode.is_some() {
        let mut summary_box = col()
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
            summary_box = summary_box.child(kv_row(
                theme,
                tr(lang, "gui.modal.confirm_summary_size"),
                format_bytes(modal.total_bytes),
                true,
            ));
        }
        if let Some(mode) = modal.mode {
            summary_box = summary_box.child(kv_row(
                theme,
                tr(lang, "gui.modal.confirm_mode"),
                format_deletion_mode(mode),
                false,
            ));
        }
        body = body.child(summary_box);
    }

    if modal.requires_checkbox {
        body = body.child(
            Checkbox::new(modal.danger_acknowledged)
                .label(tr(lang, "delete_mode.confirm_checkbox"))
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
    let can_execute =
        (!modal.requires_checkbox || modal.danger_acknowledged) && !uninstall_blocked_by_scan;
    let exec_label = if is_uninstall_review {
        tr(lang, "gui.apps.uninstall_confirm_btn")
    } else if modal.is_danger {
        tr(lang, "gui.modal.btn_execute_danger")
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

    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .justify_end()
            .child(cancel_btn)
            .child(exec_btn),
    );

    let dialog_width = if is_uninstall_review {
        580.0
    } else if update_changelog_notes.is_some() {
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
            s.gui_mut().confirm_modal = None;
            s.gui_mut().uninstall_review = None;
        })
        .child(body)
        .build(k, layer);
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

    let mut body = col()
        .key("elevation-modal")
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(10.0);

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
                    plan.command.clone()
                } else {
                    format!("{program} {}", args.join(" "))
                }
            }
            broomie_core::OptimizationAction::Advisory { .. } => String::new(),
        };
        (rec.title.clone(), cmd)
    } else if !prompt.elevated_items.is_empty() {
        let first_cmd = prompt.elevated_items[0].1.command.clone();
        let summary = if prompt.elevated_items.len() == 1 {
            prompt.elevated_items[0].0.label.clone()
        } else {
            format!(
                "{} {}",
                prompt.elevated_items.len(),
                tr(lang, "gui.elevate.items_suffix")
            )
        };
        (summary, first_cmd)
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
            crate::state::ElevationTarget::Slim { paths, dry_run } => (
                format!(
                    "{} ({} {}{})",
                    tr(lang, "gui.elevate.slimmer_title"),
                    paths.len(),
                    tr(lang, "gui.elevate.bundles_unit"),
                    if *dry_run {
                        format!(", {}", tr(lang, "gui.opt.dry_run"))
                    } else {
                        String::new()
                    }
                ),
                "sudo lipo -thin arm64 ...".to_string(),
            ),
            _ => (
                tr(lang, "gui.elevate.default_target").to_string(),
                String::new(),
            ),
        }
    };

    body = body.child(kv_row(
        theme,
        tr(lang, "modal.elevate_target"),
        target_summary,
        false,
    ));

    if !cmd_preview.is_empty() {
        body = body.child(copyable_command_box(
            theme,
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
        body = body.child(pw_input);
    } else {
        body = body.child(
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
        body = body.child(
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

    body = body.child(btn_row);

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
    let act_cat = tr(lang, "gui.palette.cat_actions").to_string();
    let app_cat = tr(lang, "gui.palette.cat_appearance").to_string();

    let mut entries: Vec<CommandPaletteEntry> = GuiSection::ALL
        .iter()
        .map(|&section| CommandPaletteEntry {
            id: format!("nav:{}", section.nav_key()),
            label: tr(lang, section.i18n_key()).to_string(),
            category: nav_cat.clone(),
            shortcut: (section == GuiSection::Recovery).then(|| {
                if cfg!(target_os = "macos") {
                    "Cmd+Shift+R"
                } else {
                    "Ctrl+Shift+R"
                }
                .to_string()
            }),
            action: CommandPaletteAction::Navigate(section),
        })
        .collect();

    entries.extend([
        CommandPaletteEntry {
            id: "act:refresh".to_string(),
            label: tr(lang, "jobs.refresh").to_string(),
            category: act_cat.clone(),
            shortcut: Some(
                if cfg!(target_os = "macos") {
                    "Cmd+R"
                } else {
                    "Ctrl+R"
                }
                .to_string(),
            ),
            action: CommandPaletteAction::RefreshCurrentSection,
        },
        CommandPaletteEntry {
            id: "act:smart-care".to_string(),
            label: tr(lang, "gui.palette.run_smart_care").to_string(),
            category: act_cat.clone(),
            shortcut: None,
            action: CommandPaletteAction::SmartCareScan,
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
            category: act_cat,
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
            category: app_cat,
            shortcut: None,
            action: CommandPaletteAction::ToggleLanguage,
        },
    ]);
    entries
}

pub(crate) fn filtered_palette_entries(
    lang: Language,
    raw_query: &str,
) -> Vec<CommandPaletteEntry> {
    let query = raw_query.trim().to_ascii_lowercase();
    build_palette_entries(lang)
        .into_iter()
        .filter(|e| {
            query.is_empty()
                || e.label.to_ascii_lowercase().contains(&query)
                || e.category.to_ascii_lowercase().contains(&query)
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
        .gap(4.0)
        .max_h(320.0)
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
        for (idx, entry) in entries.into_iter().enumerate() {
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
                        .color(k.c.text_base),
                )
                .child(text(&entry.category).font(k.ty.small).color(k.c.text_muted))
                .child(spacer());
            if let Some(sc) = &entry.shortcut {
                item_row = item_row.child(neutral_badge(theme, sc));
            }
            rows_col = rows_col.child(item_row);
        }
    }

    let body = col()
        .key("command-palette-modal")
        .w_full()
        .px(16.0)
        .pb(16.0)
        .gap(10.0)
        .child(search_box)
        .child(rows_col);

    Dialog::new("palette", tr(lang, "nav.palette_btn"))
        .open(true)
        .width(560.0)
        .fit()
        .on_close(|s: &mut S| {
            s.gui_mut().command_palette.open = false;
        })
        .child(body)
        .build(k, layer);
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
        .px(16.0)
        .pb(16.0)
        .gap(10.0);

    let mode_text = format_runtime_mode_badge(&state.runtime_info.mode);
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
                    format_elapsed_secs(ds.uptime_secs),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "jobs.active_commands"),
                    ds.active_commands.to_string(),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "jobs.active_count"),
                    ds.active_jobs.to_string(),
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
                let elapsed = format_elapsed_secs(now_ms.saturating_sub(task.started_at_ms) / 1000);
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
        el().w_full()
            .min_w(0.0)
            .max_h(360.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(jobs_list),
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
            s.gui_mut().jobs_drawer_open = false;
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
                detail: "Cleaner / Dev Caches -> ScanCleaners".to_string(),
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
