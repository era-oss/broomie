use std::borrow::Cow;
use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::platform::OsKind;
use broomie_core::recovery::DestinationCheck;
use broomie_i18n::{format_date, format_datetime, tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{Align, El, Tx, col, el, row, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, RollingText, Table, TableColumn,
    TableStyle, TextInput,
};

use super::safe_destination_flow_strip;
use crate::components::filter_bar::{
    FilterToolbar, filter_count_label, filter_search_input, list_selection_header,
};
use crate::components::inspector::{
    StickyActionDock, apply_card_surface, bento_card, callout_banner, empty_state, kv_row,
    neutral_badge, status_pill,
};
use crate::state::{
    FilePickTarget, FolderPickTarget, GuiAction, GuiState, PermissionId, RecoveryInspectorTarget,
    TaskSlot, format_bytes_localized,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_trash_undo<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    // 1. Audit-log 1-Click Undo sessions
    let undo_body = if rec.audit_undo_sessions.is_empty() {
        empty_state(
            theme,
            "recovery-undo-empty",
            tr(lang, "recovery.undo.sessions_title"),
            tr(lang, "recovery.undo.empty"),
        )
    } else {
        let mut list = col().w_full().min_w(0.0).gap(6.0);
        for (idx, sess) in rec.audit_undo_sessions.iter().enumerate() {
            let sid = sess.session_id.clone();
            let can_undo = !sess.matched_items.is_empty();
            list = list.child(
                row()
                    .key(format!("recovery-undo-session-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(10.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_weak)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(
                                    if sess.matched_items.is_empty()
                                        && !sess.unmatched_paths.is_empty()
                                        && !rec.trash_permission_notices.is_empty()
                                    {
                                        tr_plural_fmt(
                                            lang,
                                            "gui_p.rec.undo_tracked",
                                            sess.unmatched_paths.len(),
                                            &[
                                                ("id", &sess.session_id),
                                                ("fda", tr(lang, "recovery.undo.fda_needed")),
                                            ],
                                        )
                                    } else {
                                        tr_plural_fmt(
                                            lang,
                                            "gui_p.rec.undo_matched",
                                            sess.matched_items.len(),
                                            &[
                                                ("id", &sess.session_id),
                                                (
                                                    "bytes",
                                                    &format_bytes_localized(lang, sess.total_bytes),
                                                ),
                                            ],
                                        )
                                    },
                                )
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate(),
                            )
                            .child(
                                text(format!(
                                    "{} · {}",
                                    sess.cleaner_ids.join(", "),
                                    format_datetime(lang, sess.timestamp)
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate(),
                            ),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.undo.one_click"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .disabled(!can_undo)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RequestUndoAuditSession(sid.clone()));
                            })
                            .build(k)
                            .key(format!("recovery-undo-btn-{idx}")),
                    ),
            );
        }
        list
    };

    let undo_card = bento_card(
        theme,
        "recovery-undo-sessions-card",
        tr(lang, "recovery.undo.sessions_title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoveryTrash);
                })
                .build(k)
                .key("recovery-refresh-trash-btn"),
        ],
        undo_body,
    );

    // 2. System Trash browser (Virtualized rune_kit::Table)
    let filtered_count = rec.filtered_trash_items_len(&state.search_query);
    let dest_label = rec
        .trash_restore_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "recovery.trash.original_path").to_string());

    let trash_controls = FilterToolbar::new(
        "recovery-trash-filter-toolbar",
        tr(lang, "gui.filter.title"),
    )
    .leading(filter_search_input(
        theme,
        "recovery-trash-search",
        tr(lang, "recovery.trash.search_placeholder"),
        &state.widgets.recovery_trash_search_edit,
        |s: &mut S| &mut s.gui_mut().widgets.recovery_trash_search_edit,
        move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.recovery_trash_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetRecoveryTrashSearch(val));
        },
    ))
    .trailing(filter_count_label(
        theme,
        lang,
        filtered_count,
        rec.trash_items.len().max(filtered_count),
    ))
    .build(theme);

    let all_trash_selected = !rec.trash_items.is_empty()
        && rec
            .trash_items
            .iter()
            .all(|t| rec.selected_trash_ids.contains(&t.id));
    let selected_trash_bytes: u64 = rec
        .trash_items
        .iter()
        .filter(|t| rec.selected_trash_ids.contains(&t.id))
        .fold(0u64, |acc, t| acc.saturating_add(t.size_bytes));
    let trash_sel_header = list_selection_header(
        theme,
        "recovery-trash-selection-bar",
        all_trash_selected,
        tr(lang, "gui.cleaner.select_all"),
        "recovery-trash-select-all-btn",
        GuiAction::SelectAllTrashItems,
        vec![(
            "recovery-trash-clear-sel-btn".to_string(),
            tr(lang, "gui.filter.clear_short").to_string(),
            GuiAction::ClearTrashSelection,
        )],
        format!(
            "{} · {}",
            tr_args(
                lang,
                "gui.cleaner.selected",
                &[&rec.selected_trash_ids.len().to_string()],
            ),
            format_bytes_localized(lang, selected_trash_bytes),
        ),
        dispatch,
    );

    let trash_table_el = if filtered_count == 0 {
        let empty_desc = if rec.trash_permission_notices.is_empty() {
            tr(lang, "recovery.trash.empty")
        } else {
            tr(lang, "recovery.trash.empty_permission_denied")
        };
        empty_state(
            theme,
            "recovery-trash-empty",
            tr(lang, "recovery.trash.title"),
            empty_desc,
        )
    } else {
        let kit_for_cell = k.clone();
        let accent = k.c.text_accent;
        let table = Table::new(
            |s: &S| &s.gui().widgets.recovery_trash_table,
            |s: &mut S| &mut s.gui_mut().widgets.recovery_trash_table,
            |s: &S| {
                let g = s.gui();
                g.recovery.filtered_trash_items_len(&g.search_query)
            },
            |s: &S, i| {
                let g = s.gui();
                g.recovery
                    .filtered_trash_item_at(&g.search_query, i)
                    .map(|it| Cow::Owned(it.id.clone()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("sel", "")
                .label(tr(lang, "recovery.trash.col_select"))
                .width(36.0)
                .min(36.0)
                .max(36.0)
                .resizable(false),
        )
        .column(
            TableColumn::new("name", tr(lang, "gui.sort.name"))
                .flex(1.6)
                .min(140.0),
        )
        .column(
            TableColumn::new("orig", tr(lang, "recovery.trash.col.original_path"))
                .flex(2.0)
                .min(160.0),
        )
        .column(
            TableColumn::new("deleted", tr(lang, "recovery.trash.col.deleted_at"))
                .width(136.0)
                .min(110.0),
        )
        .column(
            TableColumn::new("size", tr(lang, "gui.sort.size"))
                .width(96.0)
                .min(76.0)
                .align(Align::End),
        )
        .style(TableStyle {
            row_height: 36.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let g = s.gui();
            let Some(item) = g.recovery.filtered_trash_item_at(&g.search_query, i) else {
                return Cell::text("");
            };
            match col_id {
                "sel" => {
                    let selected = g.recovery.selected_trash_ids.contains(&item.id);
                    let id_toggle = item.id.clone();
                    Cell::el(
                        Checkbox::new(selected)
                            .label(&item.name)
                            .hide_label()
                            .on_toggle_tx(move |st: &mut S, tx: &mut Tx| {
                                dispatch(st, tx, GuiAction::ToggleTrashItem(id_toggle.clone()));
                            })
                            .build(&kit_for_cell),
                    )
                }
                "name" => Cell::el(
                    text(&item.name)
                        .key(format!("recovery-trash-row-{i}"))
                        .font(kit_for_cell.ty.small)
                        .color(kit_for_cell.c.text_base)
                        .truncate(),
                ),
                "orig" => Cell::text(
                    item.original_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "—".to_string()),
                )
                .muted()
                .mono(),
                "deleted" => Cell::text(
                    item.deleted_at
                        .map(|dt| format_datetime(g.active_lang(), dt))
                        .unwrap_or_else(|| "—".to_string()),
                )
                .muted()
                .mono(),
                _ => Cell::text(format_bytes_localized(g.active_lang(), item.size_bytes))
                    .mono()
                    .color(accent),
            }
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::InspectRecoveryItem(RecoveryInspectorTarget::TrashItem(
                    row_id.to_string(),
                )),
            );
        })
        .build(host, k);

        let table_h = (filtered_count as f32 * 36.0 + 36.0).clamp(160.0, 380.0);
        apply_card_surface(
            col()
                .w_full()
                .min_w(0.0)
                .clip_rounded(k.radius.md)
                .child(trash_sel_header)
                .child(el().w_full().h(table_h).min_h(0.0).child(table.h_full())),
            theme,
            k.radius.md,
        )
    };

    let pending_check = DestinationCheck::Unknown {
        reason: tr(lang, "gui.rec_trash.destination_volume_check_pending").to_string(),
    };
    let trash_dest_check_ref = if rec.trash_restore_dest.is_some() {
        Some(rec.current_trash_dest_check().unwrap_or(&pending_check))
    } else {
        None
    };

    let trash_dest_flow = safe_destination_flow_strip(
        theme,
        lang,
        "recovery-trash-dest-flow",
        tr(lang, "gui.rec_trash.os_trash"),
        &dest_label,
        trash_dest_check_ref,
    );

    let trash_count = rec.trash_items.len();
    let trash_total_bytes: u64 = rec
        .trash_items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let emptying_trash = state
        .visible_running_tasks()
        .iter()
        .any(|t| t.slot == TaskSlot::RecoveryEmptyTrash);
    let empty_label = if trash_count > 0 {
        format!(
            "{} ({} · {})",
            tr(lang, "recovery.trash.empty_btn"),
            trash_count,
            format_bytes_localized(lang, trash_total_bytes)
        )
    } else {
        tr(lang, "recovery.trash.empty_btn").to_string()
    };
    let mut trash_header_actions: Vec<El> = Vec::new();
    if let Some(emptied) = &rec.last_empty_trash_summary {
        let role = if emptied.failed_count > 0 {
            k.c.warning
        } else if emptied.dry_run {
            k.c.info
        } else {
            k.c.success
        };
        trash_header_actions.push(
            status_pill(
                theme,
                tr(lang, "recovery.trash.empty_last_summary")
                    .replace("{count}", &emptied.items_removed.to_string())
                    .replace("{size}", &format_bytes_localized(lang, emptied.bytes_freed)),
                role.fg,
                role.bg,
                role.border,
            )
            .key("recovery-trash-last-empty-pill"),
        );
    }
    trash_header_actions.push(
        neutral_badge(
            theme,
            format!(
                "{trash_count} · {}",
                format_bytes_localized(lang, trash_total_bytes)
            ),
        )
        .key("recovery-trash-stats-pill"),
    );
    trash_header_actions.push(
        Button::new(empty_label)
            .variant(ButtonVariant::Danger)
            .control_size(ControlSize::Small)
            .disabled(rec.trash_items.is_empty() || state.backend_read_only || emptying_trash)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RequestEmptyTrash);
            })
            .build(k)
            .key("recovery-trash-empty-btn"),
    );

    let trash_card = bento_card(
        theme,
        "recovery-trash-card",
        tr(lang, "recovery.trash.title"),
        None,
        None,
        None,
        trash_header_actions,
        col()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(trash_controls)
            .child(trash_dest_flow)
            .child(trash_table_el),
    );

    let mut root_col = col()
        .key("recovery-tab-trash-undo")
        .w_full()
        .min_w(0.0)
        .gap(12.0);

    if !rec.trash_permission_notices.is_empty() {
        let details = rec
            .trash_permission_notices
            .iter()
            .map(|n| format!("{}: {}", n.path.display(), n.hint))
            .collect::<Vec<_>>()
            .join(" · ");
        let mut actions = Vec::new();
        if matches!(state.profile.os, OsKind::MacOs { .. }) {
            actions.push(
                Button::new(tr(lang, "recovery.trash.open_fda_settings"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::GrantPermission(PermissionId::FullDiskAccess),
                        );
                    })
                    .build(k)
                    .key("recovery-trash-grant-fda-btn"),
            );
        }
        actions.push(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoveryTrash);
                })
                .build(k)
                .key("recovery-trash-permission-refresh-btn"),
        );
        root_col = root_col.child(callout_banner(
            theme,
            "recovery-trash-permission-banner",
            tr(lang, "recovery.trash.permission_title"),
            details,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            actions,
        ));
    }

    let trash_dock = StickyActionDock::new("recovery-trash-action-dock")
        .leading(neutral_badge(
            theme,
            tr_fmt(lang, "gui.rec_trash.dest", &[("dest_label", &dest_label)]),
        ))
        .leading(
            RollingText::new(
                "recovery-trash-dock-bytes",
                format_bytes_localized(lang, selected_trash_bytes),
            )
            .font(theme.ty_kpi)
            .color(k.c.text_accent)
            .duration(0.38)
            .reduced_motion(reduced_motion)
            .build(k),
        )
        .center(
            row()
                .shrink()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    Button::new(tr(lang, "picker.choose_folder"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PickFolder(FolderPickTarget::RecoveryTrashDest),
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "gui.rec_trash.reset_path"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(rec.trash_restore_dest.is_none())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoveryTrashRestoreDest(None));
                        })
                        .build(k)
                        .key("recovery-trash-dest-reset-btn"),
                ),
        )
        .trailing(
            Button::new(tr(lang, "recovery.trash.restore_selected"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Regular)
                .disabled(rec.selected_trash_ids.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestRestoreSelectedTrash);
                })
                .build(k)
                .key("recovery-trash-restore-btn"),
        )
        .build(theme)
        .role("region");

    root_col
        .child(undo_card)
        .child(trash_card)
        .child(el().w_full().h(76.0).a11y_hidden())
        .child(trash_dock)
}

/// Dedicated Opt-In Zero-Copy CoW Recovery Vault tab (promoted from Trash & Undo).
pub(super) fn render_cow_vault<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let vault_enabled = state.config.vault_config.enabled;
    let vault_status_pill = if vault_enabled {
        status_pill(
            theme,
            tr(lang, "vault.status_active"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
        .key("recovery-vault-status-pill")
    } else {
        neutral_badge(theme, tr(lang, "vault.status_disabled")).key("recovery-vault-status-pill")
    };

    let vault_controls = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            el().grow(1.0).shrink().min_w(200.0).child(
                TextInput::new(&state.widgets.vault_protect_path_edit)
                    .placeholder(tr(lang, "vault.protect_placeholder"))
                    .label(tr(lang, "vault.protect_placeholder"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.vault_protect_path_edit)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let raw = s.gui().widgets.vault_protect_path_edit.text.clone();
                        dispatch(s, tx, GuiAction::SetVaultProtectPath(PathBuf::from(raw)));
                    })
                    .build(k)
                    .key("recovery-vault-protect-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "picker.choose_file"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::PickFile(FilePickTarget::VaultProtectFile));
                })
                .build(k)
                .key("recovery-vault-pick-file-btn"),
        )
        .child(
            Button::new(tr(lang, "vault.protect_file"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(rec.vault_protect_path.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if let Some(path) = s.gui().recovery.vault_protect_path.clone() {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestProtectFileInVault {
                                path,
                                watched_root: None,
                            },
                        );
                    }
                })
                .build(k)
                .key("recovery-vault-protect-btn"),
        );

    let vault_dest_label = rec
        .trash_restore_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "gui.rec_trash.original_path_in_place_restore").to_string());

    let pending_vault_check = DestinationCheck::Unknown {
        reason: tr(lang, "gui.rec_trash.destination_volume_check_pending").to_string(),
    };
    let vault_dest_check_ref = if rec.trash_restore_dest.is_some() {
        Some(
            rec.current_trash_dest_check()
                .unwrap_or(&pending_vault_check),
        )
    } else {
        None
    };

    let vault_dest_strip = row()
        .key("recovery-vault-dest-bar")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            el().grow(1.0)
                .shrink()
                .min_w(220.0)
                .child(safe_destination_flow_strip(
                    theme,
                    lang,
                    "recovery-vault-dest-flow",
                    tr(lang, "vault.title"),
                    &vault_dest_label,
                    vault_dest_check_ref,
                )),
        )
        .child(
            Button::new(tr(lang, "picker.choose_folder"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::PickFolder(FolderPickTarget::RecoveryTrashDest),
                    );
                })
                .build(k)
                .key("recovery-vault-dest-pick-btn"),
        )
        .child(
            Button::new(tr(lang, "recovery.trash.col.original_path"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(rec.trash_restore_dest.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRecoveryTrashRestoreDest(None));
                })
                .build(k)
                .key("recovery-vault-dest-reset-btn"),
        );

    let mut vault_body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(vault_controls)
        .child(vault_dest_strip);

    if let Some(outcome) = &rec.last_vault_protect {
        vault_body = vault_body.child(kv_row(
            theme,
            tr(lang, "vault.protect_file"),
            format!(
                "{} -> {} ({}, evicted {})",
                outcome.entry.original_path.display(),
                outcome.entry.vault_path.display(),
                if outcome.entry.used_cow_clone {
                    tr(lang, "vault.cow_badge")
                } else {
                    tr(lang, "vault.copy_badge")
                },
                outcome.evicted_count,
            ),
            true,
        ));
    }
    if let Some(restored) = &rec.last_vault_restore {
        vault_body = vault_body.child(kv_row(
            theme,
            tr(lang, "vault.restore"),
            format!(
                "{} -> {} ({}){}",
                restored.entry_id,
                restored.destination.display(),
                format_bytes_localized(lang, restored.bytes_written),
                if restored.dry_run {
                    tr(lang, "recovery.tag_dry_run")
                } else {
                    ""
                }
            ),
            true,
        ));
    }
    if let Some(pruned) = &rec.last_vault_prune {
        vault_body = vault_body.child(kv_row(
            theme,
            tr(lang, "vault.prune_expired"),
            tr_fmt(
                lang,
                "gui_m.rec.vault_pruned",
                &[
                    ("count", &pruned.removed_count.to_string()),
                    ("bytes", &format_bytes_localized(lang, pruned.freed_bytes)),
                ],
            ),
            true,
        ));
    }

    if rec.vault_entries.is_empty() {
        vault_body = vault_body.child(empty_state(
            theme,
            "recovery-vault-empty",
            tr(lang, "vault.title"),
            tr(lang, "vault.empty"),
        ));
    } else {
        let mut entries_col = col().w_full().min_w(0.0).gap(6.0);
        for (idx, entry) in rec.vault_entries.iter().enumerate() {
            let entry_id = entry.id.clone();
            let entry_id_inspect = entry.id.clone();
            let dest_override = rec.trash_restore_dest.clone();
            let inspected = state.selected_recovery_inspector_target.as_ref()
                == Some(&RecoveryInspectorTarget::VaultEntry(entry.id.clone()));
            let cow_pill = if entry.used_cow_clone {
                status_pill(
                    theme,
                    tr(lang, "vault.cow_badge"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                )
            } else {
                neutral_badge(theme, tr(lang, "vault.copy_badge"))
            }
            .key(format!("recovery-vault-cow-badge-{idx}"));

            entries_col = entries_col.child(
                row()
                    .key(format!("recovery-vault-row-{idx}"))
                    .role("button")
                    .label(format!(
                        "{} ({}) — {} {}",
                        entry.original_path,
                        format_bytes_localized(lang, entry.size_bytes),
                        tr(lang, "vault.restore"),
                        vault_dest_label
                    ))
                    .focusable(true)
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(10.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(if inspected { k.c.info.bg } else { k.c.layer_02 })
                    .border(
                        1.0,
                        if inspected {
                            k.c.info.border
                        } else {
                            k.c.border_weak
                        },
                    )
                    .hover_fill(k.c.layer_03)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::InspectRecoveryItem(RecoveryInspectorTarget::VaultEntry(
                                entry_id_inspect.clone(),
                            )),
                        );
                    })
                    .child(cow_pill)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(&entry.original_path)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(tr_fmt(
                                    lang,
                                    "vault.entry_meta",
                                    &[
                                        ("size", &format_bytes_localized(lang, entry.size_bytes)),
                                        ("root", &entry.watched_root),
                                        ("expires", &format_date(lang, entry.expires_at)),
                                    ],
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate(),
                            ),
                    )
                    .child(
                        Button::new(tr(lang, "vault.restore"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestRestoreVaultEntry {
                                        entry_id: entry_id.clone(),
                                        dest_override: dest_override.clone(),
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("recovery-vault-restore-btn-{idx}")),
                    ),
            );
        }
        vault_body = vault_body.child(entries_col);
    }

    col()
        .key("recovery-tab-vault")
        .w_full()
        .min_w(0.0)
        .child(bento_card(
            theme,
            "recovery-vault-card",
            tr(lang, "vault.title"),
            Some(tr(lang, "vault.subtitle").to_string()),
            Some(k.c.info.fg),
            None,
            vec![
                vault_status_pill,
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshVaultEntries);
                    })
                    .build(k)
                    .key("recovery-vault-refresh-btn"),
                Button::new(tr(lang, "vault.prune_expired"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestPruneVaultExpired);
                    })
                    .build(k)
                    .key("recovery-vault-prune-btn"),
            ],
            vault_body,
        ))
}
