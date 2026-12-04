//! Global overlay modals: ConfirmModal, ElevationModal, CommandPalette, BackgroundJobsDrawer,
//! and Linux in-window PopupMenu / FieldMenu fallbacks.

use broomie_core::{BackgroundJobState, DeletionMode, Language};
use broomie_i18n::tr;
use rune::{
    El, FieldMenuRequest, PopupEntry, PopupMenuRequest, ScrollSpec, Tx, col, row, spacer, text,
};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Dialog, Menu, MenuItem, TextInput, glyphs,
};

use crate::components::inspector::{copyable_command_box, kv_row, neutral_badge, status_pill};
use crate::state::{
    CommandPaletteAction, CommandPaletteEntry, GuiAction, GuiSection, GuiState, format_bytes,
    format_deletion_mode, format_runtime_mode_badge,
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

    if modal.is_danger {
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

    body = body.child(
        text(&modal.message)
            .font(k.ty.body)
            .color(k.c.text_base)
            .wrap()
            .w_full(),
    );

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

    let can_execute = !modal.requires_checkbox || modal.danger_acknowledged;
    let exec_btn = Button::new(if modal.is_danger {
        tr(lang, "gui.modal.btn_execute_danger")
    } else {
        tr(lang, "gui.modal.btn_run")
    })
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

    Dialog::new("confirm", &modal.title)
        .open(true)
        .width(500.0)
        .fit()
        .close_button(false)
        .on_close(|s: &mut S| {
            s.gui_mut().confirm_modal = None;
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
                    format!("{}s", ds.uptime_secs),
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

    if state.background_jobs.is_empty() {
        body = body.child(
            text(tr(lang, "jobs.empty"))
                .font(k.ty.body)
                .color(k.c.text_muted),
        );
    } else {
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
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    col()
                        .grow(1.0)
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
                                dispatch(s, tx, GuiAction::AttachBackgroundJob(jid_attach.clone()));
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "jobs.cancel"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CancelBackgroundJob(jid_cancel.clone()));
                            })
                            .build(k),
                    );
            }
            body = body.child(job_row);
        }
    }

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
