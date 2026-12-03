//! 4-Tier Data Recovery & Disk Imaging view:
//! 1. Trash & Undo (Broomie 1-Click Undo clean sessions + system Trash browser & restore)
//! 2. Snapshots (read-only APFS/Btrfs/ZFS/VSS snapshot browser & copy-out restore)
//! 3. Deep Scan & Carving (Safety banners, Unused/Full scan, Virtual Tree <-> Type List, Preview, Destination Guard)
//! 4. Drive Check & Imaging (MBR/GPT partition table, `.img`+`.map` imaging, Saved Sessions, Sector Hex Viewer)

use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::recovery::{
    ConflictPolicy, DestinationCheck, PartitionEntry, PreviewKind, Recoverability, ScanMode,
    ValidationLevel,
};
use broomie_i18n::tr;
use rune::{Cx, El, ScrollSpec, SurfaceFit, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Progress, SegmentedControl, SplitPane, TextInput,
    Tree, TreeItem,
};

use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card, status_pill};
use crate::state::{
    ALL_MEDIA_CATEGORIES, FilePickTarget, FolderPickTarget, GuiAction, GuiState, RecoverySubTab,
    RecoveryViewMode, format_bytes, format_sector_hex_dump, media_category_label,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the 4-tier Data Recovery & Disk Imaging view.
pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let rec = &state.recovery;

    let sub_labels: Vec<&str> = RecoverySubTab::ALL
        .iter()
        .map(|tab| tr(lang, tab.i18n_key()))
        .collect();
    let sub_idx = RecoverySubTab::ALL.iter().position(|&t| t == rec.sub_tab);

    let policy_label = match rec.conflict_policy {
        ConflictPolicy::Rename => "Conflict: Rename",
        ConflictPolicy::Skip => "Conflict: Skip",
    };
    let next_policy = match rec.conflict_policy {
        ConflictPolicy::Rename => ConflictPolicy::Skip,
        ConflictPolicy::Skip => ConflictPolicy::Rename,
    };

    let mut top_bar = row()
        .key("recovery-top-bar")
        .w_full()
        .padding(10.0)
        .gap(10.0)
        .flex_wrap()
        .center_y()
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(
            SegmentedControl::new(&sub_labels, sub_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&tab) = RecoverySubTab::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetRecoverySubTab(tab));
                    }
                })
                .build(k)
                .key("recovery-subtab-tabs"),
        )
        .child(spacer())
        .child(
            Checkbox::new(rec.dry_run)
                .label(tr(lang, "recovery.confirm.dry_run"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleRecoveryDryRun);
                })
                .build(k)
                .key("recovery-dry-run-toggle"),
        )
        .child(
            Button::new(policy_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRecoveryConflictPolicy(next_policy));
                })
                .build(k)
                .key("recovery-conflict-toggle"),
        );

    if let Some(exp) = &rec.last_export_summary {
        let role = if exp.failed > 0 {
            k.c.warning
        } else {
            k.c.success
        };
        let tag = if exp.dry_run { " [Dry-Run]" } else { "" };
        top_bar = top_bar.child(
            status_pill(
                theme,
                format!(
                    "Last Export{tag}: {} ok / {} skip / {} err",
                    exp.succeeded, exp.skipped, exp.failed
                ),
                role.fg,
                role.bg,
                role.border,
            )
            .key("recovery-last-export-pill"),
        );
    }

    let body = match rec.sub_tab {
        RecoverySubTab::TrashUndo => render_trash_undo(state, theme, lang, dispatch),
        RecoverySubTab::Snapshots => render_snapshots(state, theme, lang, dispatch),
        RecoverySubTab::DeepScan => render_deep_scan(host, state, theme, lang, dispatch),
        RecoverySubTab::Imaging => render_imaging(state, theme, lang, dispatch),
    };

    col()
        .key("view-recovery")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(
            col()
                .gap(2.0)
                .child(
                    text(tr(lang, "recovery.title"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(tr(lang, "recovery.subtitle"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                ),
        )
        .child(top_bar)
        .child(body)
}

fn render_trash_undo<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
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
        let mut list = col().w_full().gap(6.0);
        for (idx, sess) in rec.audit_undo_sessions.iter().enumerate() {
            let sid = sess.session_id.clone();
            let can_undo = !sess.matched_items.is_empty();
            list = list.child(
                row()
                    .key(format!("recovery-undo-session-{idx}"))
                    .w_full()
                    .padding(10.0)
                    .gap(10.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(format!(
                                    "{} • {} matched item(s) ({})",
                                    sess.session_id,
                                    sess.matched_items.len(),
                                    format_bytes(sess.total_bytes)
                                ))
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate(),
                            )
                            .child(
                                text(format!(
                                    "{} • {}",
                                    sess.cleaner_ids.join(", "),
                                    sess.timestamp.format("%Y-%m-%d %H:%M UTC")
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

    let undo_card = section_card(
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

    // 2. System Trash browser
    let filtered = rec.filtered_trash_items(&state.search_query);
    let dest_label = rec
        .trash_restore_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "Original Path".to_string());

    let trash_controls = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                TextInput::new(&state.widgets.recovery_trash_search_edit)
                    .placeholder(tr(lang, "recovery.trash.search_placeholder"))
                    .width(Some(280.0))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_trash_search_edit)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().widgets.recovery_trash_search_edit.text.clone();
                        dispatch(s, tx, GuiAction::SetRecoveryTrashSearch(val));
                    })
                    .build(k)
                    .key("recovery-trash-search"),
            )
            .child(
                Button::new("Select All")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectAllTrashItems);
                    })
                    .build(k),
            )
            .child(
                Button::new("Clear")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ClearTrashSelection);
                    })
                    .build(k),
            )
            .child(spacer())
            .child(neutral_badge(theme, format!("Dest: {dest_label}")))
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
                Button::new("Original Path")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(rec.trash_restore_dest.is_none())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetRecoveryTrashRestoreDest(None));
                    })
                    .build(k)
                    .key("recovery-trash-dest-reset-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.trash.restore_selected"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(rec.selected_trash_ids.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestRestoreSelectedTrash);
                    })
                    .build(k)
                    .key("recovery-trash-restore-btn"),
            ),
    );

    let mut trash_rows = col().w_full().gap(6.0);
    if filtered.is_empty() {
        trash_rows = trash_rows.child(empty_state(
            theme,
            "recovery-trash-empty",
            tr(lang, "recovery.trash.title"),
            tr(lang, "recovery.trash.empty"),
        ));
    } else {
        for (idx, item) in filtered.iter().take(150).enumerate() {
            let selected = rec.selected_trash_ids.contains(&item.id);
            let id_toggle = item.id.clone();
            let orig = item
                .original_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string());
            let del_at = item
                .deleted_at
                .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "—".to_string());
            trash_rows = trash_rows.child(
                row()
                    .key(format!("recovery-trash-row-{idx}"))
                    .w_full()
                    .padding(8.0)
                    .gap(10.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(if selected { k.c.info.bg } else { k.c.layer_02 })
                    .border(
                        1.0,
                        if selected {
                            k.c.info.border
                        } else {
                            k.c.border_muted
                        },
                    )
                    .child(
                        Checkbox::new(selected)
                            .label(&item.name)
                            .hide_label()
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleTrashItem(id_toggle.clone()));
                            })
                            .build(k),
                    )
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(&item.name)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(format!(
                                    "{}: {orig} • {}: {del_at}",
                                    tr(lang, "recovery.trash.col.original_path"),
                                    tr(lang, "recovery.trash.col.deleted_at")
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate(),
                            ),
                    )
                    .child(
                        text(format_bytes(item.size_bytes))
                            .font(k.ty.mono)
                            .color(k.c.text_muted),
                    ),
            );
        }
    }

    let trash_card = section_card(
        theme,
        "recovery-trash-card",
        tr(lang, "recovery.trash.title"),
        None,
        None,
        None,
        Vec::new(),
        col().w_full().gap(10.0).child(trash_controls).child(
            col()
                .w_full()
                .max_h(360.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(trash_rows),
        ),
    );

    col()
        .key("recovery-tab-trash-undo")
        .w_full()
        .gap(12.0)
        .child(undo_card)
        .child(trash_card)
}

fn render_snapshots<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    let readonly_banner = row()
        .key("recovery-snapshots-readonly-banner")
        .role("status")
        .w_full()
        .padding(10.0)
        .gap(10.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.info.bg)
        .border(1.0, k.c.info.border)
        .child(
            text(tr(lang, "recovery.snapshots.read_only_note"))
                .font(k.ty.small_medium)
                .color(k.c.info.fg)
                .wrap(),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "recovery.snapshots.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoverySnapshots);
                })
                .build(k)
                .key("recovery-snapshots-refresh-btn"),
        );

    let mut left_col = col().w_full().gap(8.0);
    if rec.snapshots.is_empty() {
        left_col = left_col.child(empty_state(
            theme,
            "recovery-snapshots-empty",
            tr(lang, "recovery.snapshots.title"),
            tr(lang, "recovery.snapshots.empty"),
        ));
    } else {
        for (idx, snap) in rec.snapshots.iter().enumerate() {
            let sid = snap.id.clone();
            let active = rec.selected_snapshot_id.as_deref() == Some(snap.id.as_str());
            left_col = left_col.child(
                row()
                    .key(format!("recovery-snapshot-item-{idx}"))
                    .role("button")
                    .label(format!("{} ({:?})", snap.name, snap.provider))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(if active { k.c.info.bg } else { k.c.layer_02 })
                    .border(
                        1.0,
                        if active {
                            k.c.info.border
                        } else {
                            k.c.border_muted
                        },
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectRecoverySnapshot(sid.clone()));
                    })
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(&snap.name)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(format!("{:?} • {}", snap.provider, snap.volume))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .truncate(),
                            ),
                    )
                    .child(neutral_badge(theme, "Read-Only")),
            );
        }
    }

    // Directory entries inside selected snapshot
    if rec.selected_snapshot_id.is_some() {
        let mut dir_list = col().key("recovery-snapshot-entries").w_full().gap(4.0);
        dir_list = dir_list.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    Button::new(".. Up")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(rec.snapshot_rel_path.as_os_str().is_empty())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::NavigateSnapshotParent);
                        })
                        .build(k)
                        .key("recovery-snapshot-up-btn"),
                )
                .child(
                    text(format!("/{}", rec.snapshot_rel_path.display()))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                ),
        );
        for (idx, entry) in rec.snapshot_entries.iter().take(120).enumerate() {
            let rel = entry.rel_path.clone();
            let rel_toggle = entry.rel_path.clone();
            let selected = rec.selected_snapshot_paths.contains(&entry.rel_path);
            let mut item_row = row()
                .key(format!("recovery-snapshot-entry-{idx}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(if selected { k.c.info.bg } else { k.c.layer_01 })
                .border(1.0, k.c.border_muted)
                .child(
                    Checkbox::new(selected)
                        .label(&entry.name)
                        .hide_label()
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleSnapshotEntry(rel_toggle.clone()));
                        })
                        .build(k),
                );
            if entry.is_dir {
                item_row = item_row.child(
                    Button::new(format!("{}/", entry.name))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::BrowseSnapshotPath(rel.clone()));
                        })
                        .build(k),
                );
            } else {
                item_row = item_row.child(
                    text(&entry.name)
                        .font(k.ty.body)
                        .color(k.c.text_base)
                        .truncate(),
                );
            }
            item_row = item_row.child(spacer()).child(
                text(if entry.is_dir {
                    "DIR".to_string()
                } else {
                    format_bytes(entry.size_bytes)
                })
                .font(k.ty.mono)
                .color(k.c.text_muted),
            );
            dir_list = dir_list.child(item_row);
        }
        left_col = left_col.child(section_card(
            theme,
            "recovery-snapshot-browser-card",
            tr(lang, "recovery.snapshots.browse"),
            None,
            None,
            None,
            Vec::new(),
            dir_list,
        ));
    }

    // Right inspector for snapshot restore
    let dest_text = rec
        .snapshot_restore_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "Select safe destination folder...".to_string());
    let snap_sel = rec
        .selected_snapshot_id
        .as_ref()
        .and_then(|id| rec.snapshots.iter().find(|s| &s.id == id));

    let mut insp_col = col().w_full().gap(8.0);
    if let Some(snap) = snap_sel {
        insp_col = insp_col
            .child(kv_row(theme, "Snapshot", &snap.name, false))
            .child(kv_row(
                theme,
                "Provider",
                format!("{:?}", snap.provider),
                false,
            ))
            .child(kv_row(
                theme,
                "Root",
                snap.root_path.display().to_string(),
                true,
            ))
            .child(kv_row(theme, "Volume", &snap.volume, true));
    }
    insp_col = insp_col
        .child(kv_row(theme, "Destination", dest_text, true))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    Button::new(tr(lang, "picker.choose_folder"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PickFolder(FolderPickTarget::RecoverySnapshotDest),
                            );
                        })
                        .build(k),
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
                        .key("recovery-snapshot-restore-btn"),
                ),
        );

    let insp_card = section_card(
        theme,
        "recovery-snapshot-inspector",
        tr(lang, "recovery.snapshots.title"),
        None,
        None,
        None,
        Vec::new(),
        insp_col,
    );

    let split = SplitPane::horizontal(
        state.widgets.split_recovery_ratio,
        col()
            .w_full()
            .max_h(520.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(left_col),
        insp_card,
    )
    .key("recovery-snapshots-split")
    .min_sizes(280.0, 260.0)
    .on_change(|s: &mut S, r: f32| {
        s.gui_mut().widgets.split_recovery_ratio = r;
    })
    .build(k);

    col()
        .key("recovery-tab-snapshots")
        .w_full()
        .gap(12.0)
        .child(readonly_banner)
        .child(split)
}

fn render_deep_scan<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let locked_encrypted = rec.is_source_locked_encrypted();

    // Drive selector row + Choose Disk Image
    let mut drive_row = row()
        .key("recovery-drives-list")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y();
    for (idx, d) in rec.drives.iter().enumerate() {
        let p = d.device_path.clone();
        let active = rec.selected_source_path.as_ref() == Some(&d.device_path);
        let label = format!(
            "{} ({}) • {}",
            d.name,
            d.filesystem.as_deref().unwrap_or("raw"),
            format_bytes(d.total_bytes)
        );
        drive_row = drive_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectRecoverySource(p.clone()));
                })
                .build(k)
                .key(format!("recovery-drive-btn-{idx}")),
        );
    }
    drive_row = drive_row
        .child(
            Button::new(tr(lang, "recovery.scan.choose_image"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::PickFile(FilePickTarget::RecoveryDiskImageSource),
                    );
                })
                .build(k)
                .key("recovery-choose-image-btn"),
        )
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoveryDrives);
                })
                .build(k),
        );

    let mut source_col = col().w_full().gap(8.0).child(drive_row);
    if let Some(src) = &rec.selected_source_path {
        source_col = source_col.child(kv_row(
            theme,
            tr(lang, "recovery.scan.source_label"),
            src.display().to_string(),
            true,
        ));
    }

    // Automatic Safety Banners driven from active_drive() / inspection
    if let Some(drive) = rec.active_drive() {
        if locked_encrypted {
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-encrypted",
                format!(
                    "{} ({:?})",
                    tr(lang, "recovery.warn.encrypted_locked"),
                    drive.encryption
                ),
                true,
            ));
        }
        if drive.is_ssd == Some(true) {
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-trim",
                tr(lang, "recovery.warn.ssd_trim"),
                false,
            ));
        }
        if drive.is_system_volume {
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-system",
                tr(lang, "recovery.warn.system_volume"),
                false,
            ));
        }
    }
    if let Some(insp) = &rec.inspection {
        for (idx, warn) in insp.warnings.iter().enumerate() {
            source_col = source_col.child(safety_banner(
                theme,
                format!("recovery-insp-warn-{idx}"),
                warn,
                false,
            ));
        }
    }

    // Scan Mode + Category filter chips + Action buttons
    let mode_labels = [
        tr(lang, "recovery.scan.mode_unused"),
        tr(lang, "recovery.scan.mode_full"),
    ];
    let mode_idx = match rec.scan_mode {
        ScanMode::UnusedOnly => Some(0),
        ScanMode::FullRaw => Some(1),
    };

    let mut cat_row = row().w_full().gap(6.0).flex_wrap().center_y().child(
        Button::new("All Types")
            .variant(if rec.selected_categories.is_empty() {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ClearRecoveryCategories);
            })
            .build(k),
    );
    for cat in ALL_MEDIA_CATEGORIES {
        let active = rec.selected_categories.contains(&cat);
        cat_row = cat_row.child(
            Button::new(media_category_label(cat))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleRecoveryCategory(cat));
                })
                .build(k),
        );
    }

    let scan_actions = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            SegmentedControl::new(&mode_labels, mode_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    let mode = if idx == 1 {
                        ScanMode::FullRaw
                    } else {
                        ScanMode::UnusedOnly
                    };
                    dispatch(s, tx, GuiAction::SetRecoveryScanMode(mode));
                })
                .build(k)
                .key("recovery-scan-mode"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "recovery.scan.start"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(rec.selected_source_path.is_none() || rec.scanning || locked_encrypted)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StartRecoveryScan);
                })
                .build(k)
                .key("recovery-start-scan-btn"),
        )
        .child(
            Button::new(tr(lang, "recovery.scan.run_background"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(
                    rec.selected_source_path.is_none()
                        || locked_encrypted
                        || !matches!(
                            state.runtime_info.mode,
                            broomie_core::BackendMode::Daemon { .. }
                        ),
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SubmitRecoveryScanBackgroundJob);
                })
                .build(k)
                .key("recovery-bg-scan-btn"),
        )
        .child(
            Button::new(tr(lang, "recovery.scan.cancel"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(!rec.scanning)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CancelRecoveryScan);
                })
                .build(k)
                .key("recovery-cancel-scan-btn"),
        );

    source_col = source_col.child(cat_row).child(scan_actions);

    if let Some(prog) = &rec.scan_progress {
        let pct = if prog.total_bytes > 0 {
            Some((prog.bytes_scanned as f32 / prog.total_bytes as f32).clamp(0.0, 1.0))
        } else {
            None
        };
        source_col = source_col.child(
            col()
                .key("recovery-scan-progress")
                .w_full()
                .gap(4.0)
                .child(
                    text(format!(
                        "{}: {} / {} • {} candidate(s) • {} bad ranges",
                        prog.phase,
                        format_bytes(prog.bytes_scanned),
                        format_bytes(prog.total_bytes),
                        prog.candidates_found,
                        prog.bad_sector_ranges
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                )
                .child(Progress::new(pct).build(k)),
        );
    }

    let source_card = section_card(
        theme,
        "recovery-source-card",
        tr(lang, "recovery.scan.source_label"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        source_col,
    );

    // Results split pane: Tree <-> Type List on left, Preview + Export Gate on right
    let view_labels = [
        tr(lang, RecoveryViewMode::VirtualTree.i18n_key()),
        tr(lang, RecoveryViewMode::TypeList.i18n_key()),
    ];
    let view_idx = RecoveryViewMode::ALL
        .iter()
        .position(|&m| m == rec.view_mode);

    let filtered = rec.filtered_candidates(&state.search_query);

    let mut left_header = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            SegmentedControl::new(&view_labels, view_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&m) = RecoveryViewMode::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetRecoveryViewMode(m));
                    }
                })
                .build(k)
                .key("recovery-view-mode"),
        )
        .child(
            TextInput::new(&state.widgets.recovery_cand_search_edit)
                .placeholder("Filter candidates...")
                .width(Some(180.0))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_cand_search_edit)
                .on_change(move |s: &mut S, tx: &mut Tx| {
                    let val = s.gui().widgets.recovery_cand_search_edit.text.clone();
                    dispatch(s, tx, GuiAction::SetRecoveryCandidateSearch(val));
                })
                .build(k)
                .key("recovery-cand-search"),
        )
        .child(
            Button::new("Select All")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectAllRecoveryCandidates);
                })
                .build(k),
        )
        .child(
            Button::new("Clear")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearRecoveryCandidates);
                })
                .build(k),
        );

    let rec_filters: [(&str, Option<&str>); 6] = [
        ("All", None),
        (tr(lang, "recovery.score.high"), Some("high")),
        (tr(lang, "recovery.score.partial"), Some("partial")),
        (tr(lang, "recovery.score.overwritten"), Some("overwritten")),
        (tr(lang, "recovery.score.trim_suspected"), Some("trim")),
        (tr(lang, "recovery.score.unverified"), Some("unverified")),
    ];
    for (lbl, key_opt) in rec_filters {
        let active = rec.recoverability_filter.as_deref() == key_opt;
        let next_filter = key_opt.map(str::to_string);
        left_header = left_header.child(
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
                        GuiAction::SetRecoveryRecoverabilityFilter(next_filter.clone()),
                    );
                })
                .build(k),
        );
    }

    let left_body = match rec.view_mode {
        RecoveryViewMode::VirtualTree => {
            if !state.widgets.recovery_tree_model.is_empty() {
                let tree_el = Tree::new(
                    |s: &S| &s.gui().widgets.recovery_tree_model,
                    |s: &mut S| &mut s.gui_mut().widgets.recovery_tree_model,
                    |node| &node.label,
                )
                .row(|node, _row| TreeItem::new(&node.label).badge(&node.size_label))
                .on_select(move |s: &mut S, id: &str, tx: &mut Tx| {
                    if let Some(cid) = s
                        .gui()
                        .widgets
                        .recovery_tree_model
                        .get(id)
                        .and_then(|n| n.candidate_id)
                    {
                        dispatch(s, tx, GuiAction::FocusRecoveryCandidate(cid));
                    }
                })
                .scroll_bar(true)
                .build(host, k);
                col()
                    .key("recovery-virtual-tree")
                    .w_full()
                    .h(380.0)
                    .min_h(0.0)
                    .padding(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(tree_el)
            } else {
                empty_state(
                    theme,
                    "recovery-virtual-tree-empty",
                    tr(lang, "recovery.scan.view_tree"),
                    tr(lang, "recovery.scan.empty"),
                )
            }
        }
        RecoveryViewMode::TypeList => {
            if filtered.is_empty() {
                empty_state(
                    theme,
                    "recovery-candidate-list-empty",
                    tr(lang, "recovery.scan.view_list"),
                    tr(lang, "recovery.scan.empty"),
                )
            } else {
                let mut rows = col().key("recovery-candidate-list").w_full().gap(6.0);
                for c in filtered.iter().take(200) {
                    let cid = c.id;
                    let selected = rec.selected_candidate_ids.contains(&cid);
                    let focused = rec.focused_candidate_id == Some(cid);
                    let display_name = c
                        .original_name
                        .clone()
                        .unwrap_or_else(|| format!("carved_{}.{}", c.id, c.extension));
                    rows = rows.child(
                        row()
                            .key(format!("recovery-cand-row-{cid}"))
                            .role("button")
                            .label(format!("{display_name} ({})", format_bytes(c.size_bytes)))
                            .w_full()
                            .padding(8.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.sm)
                            .fill(if focused || selected {
                                k.c.info.bg
                            } else {
                                k.c.layer_02
                            })
                            .border(
                                1.0,
                                if focused {
                                    k.c.info.fg
                                } else {
                                    k.c.border_muted
                                },
                            )
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::FocusRecoveryCandidate(cid));
                            })
                            .child(
                                Checkbox::new(selected)
                                    .label(&display_name)
                                    .hide_label()
                                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::ToggleRecoveryCandidate(cid));
                                    })
                                    .build(k),
                            )
                            .child(
                                col()
                                    .grow(1.0)
                                    .shrink()
                                    .gap(2.0)
                                    .child(
                                        text(&display_name)
                                            .font(k.ty.ui_medium)
                                            .color(k.c.text_base)
                                            .truncate(),
                                    )
                                    .child(
                                        text(format!(
                                            "{} • {} • offset 0x{:x}",
                                            c.kind,
                                            c.virtual_path.as_deref().unwrap_or("—"),
                                            c.offset
                                        ))
                                        .font(k.ty.small)
                                        .color(k.c.text_muted)
                                        .truncate(),
                                    ),
                            )
                            .child(recoverability_badge(theme, lang, c.recoverability))
                            .child(
                                text(format_bytes(c.size_bytes))
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted),
                            ),
                    );
                }
                col()
                    .w_full()
                    .max_h(380.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(rows)
            }
        }
    };

    let left_pane = col().w_full().gap(8.0).child(left_header).child(left_body);

    let right_pane = render_candidate_inspector(state, theme, lang, dispatch);

    let split = SplitPane::horizontal(state.widgets.split_recovery_ratio, left_pane, right_pane)
        .key("recovery-results-split")
        .min_sizes(300.0, 280.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_recovery_ratio = r;
        })
        .build(k);

    col()
        .key("recovery-tab-deep-scan")
        .w_full()
        .gap(12.0)
        .child(source_card)
        .child(split)
}

fn render_candidate_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let mut insp_col = col().key("recovery-inspector-pane").w_full().gap(10.0);

    if let Some(cand) = rec.focused_candidate() {
        let cid = cand.id;
        let selected = rec.selected_candidate_ids.contains(&cid);
        let title = cand
            .original_name
            .clone()
            .unwrap_or_else(|| format!("carved_{}.{}", cand.id, cand.extension));
        let mut meta = col()
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(recoverability_badge(theme, lang, cand.recoverability))
                    .child(neutral_badge(theme, format!("{:?}", cand.validation)))
                    .child(spacer())
                    .child(
                        Button::new(if selected { "Deselect" } else { "Select" })
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleRecoveryCandidate(cid));
                            })
                            .build(k),
                    ),
            )
            .child(kv_row(theme, "Kind", &cand.kind, false))
            .child(kv_row(theme, "Size", format_bytes(cand.size_bytes), true))
            .child(kv_row(
                theme,
                "Offset / Extents",
                format!("0x{:x} ({} extent(s))", cand.offset, cand.extents.len()),
                true,
            ))
            .child(kv_row(
                theme,
                "Virtual Path",
                cand.virtual_path.as_deref().unwrap_or("—"),
                true,
            ));

        if cand.validation == ValidationLevel::Unverified
            || cand.recoverability == Recoverability::Unverified
        {
            meta = meta.child(safety_banner(
                theme,
                "recovery-warn-unverified",
                tr(lang, "recovery.warn.unverified_file"),
                false,
            ));
        }

        // Preview rendering
        if let Some(prev) = &rec.preview
            && prev.candidate_id == cid
        {
            let mut prev_box = col()
                .key("recovery-preview-box")
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted);
            match prev.kind {
                PreviewKind::ImageThumbnailPng => {
                    if let Some((px_id, px)) = &state.widgets.recovery_preview_pixels
                        && *px_id == cid
                    {
                        prev_box = prev_box.child(
                            el().key("recovery-preview-image")
                                .w(240.0)
                                .h(180.0)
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
                    let body_txt = prev.text.as_deref().unwrap_or("");
                    prev_box = prev_box.child(
                        text(body_txt)
                            .key("recovery-preview-text")
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .wrap(),
                    );
                }
                PreviewKind::Unsupported => {
                    prev_box = prev_box.child(
                        text(prev.note.as_deref().unwrap_or("Preview unavailable."))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    );
                }
            }
            meta = meta.child(prev_box);
        }

        insp_col = insp_col.child(section_card(
            theme,
            "recovery-candidate-detail-card",
            title,
            Some(tr(lang, "recovery.scan.preview_title").to_string()),
            None,
            None,
            Vec::new(),
            meta,
        ));
    } else {
        insp_col = insp_col.child(empty_state(
            theme,
            "recovery-no-preview",
            tr(lang, "recovery.scan.preview_title"),
            tr(lang, "recovery.scan.no_preview"),
        ));
    }

    // Export destination & Different-Volume Destination Guard
    let mut gate_col = col().key("recovery-export-gate").w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&state.widgets.recovery_export_dest_edit)
                    .placeholder("Separate destination folder...")
                    .width(Some(240.0))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_export_dest_edit)
                    .on_submit(move |s: &mut S, tx: &mut Tx| {
                        let raw = s
                            .gui()
                            .widgets
                            .recovery_export_dest_edit
                            .text
                            .trim()
                            .to_string();
                        if !raw.is_empty() {
                            dispatch(s, tx, GuiAction::SetRecoveryExportDest(PathBuf::from(raw)));
                        }
                    })
                    .build(k)
                    .key("recovery-export-dest-input"),
            )
            .child(
                Button::new(tr(lang, "picker.choose_folder"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::PickFolder(FolderPickTarget::RecoveryExportDest),
                        );
                    })
                    .build(k)
                    .key("recovery-export-dest-btn"),
            ),
    );

    if let Some(chk) = rec.current_export_dest_check() {
        match chk {
            DestinationCheck::Separate => {
                gate_col = gate_col.child(
                    status_pill(
                        theme,
                        "Safe separate destination verified",
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    )
                    .key("recovery-dest-separate-badge"),
                );
            }
            DestinationCheck::SameDrive { reason } => {
                gate_col = gate_col.child(safety_banner(
                    theme,
                    "recovery-dest-same-drive-banner",
                    format!(
                        "{} ({reason})",
                        tr(lang, "recovery.warn.same_drive_blocked")
                    ),
                    true,
                ));
            }
            DestinationCheck::Unknown { reason } => {
                gate_col = gate_col
                    .child(safety_banner(
                        theme,
                        "recovery-dest-unknown-banner",
                        format!(
                            "{} ({reason})",
                            tr(lang, "recovery.warn.unknown_drive_confirm")
                        ),
                        false,
                    ))
                    .child(
                        Checkbox::new(rec.allow_unknown_destination)
                            .label("I confirm destination is on a separate volume")
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleRecoveryAllowUnknownDest);
                            })
                            .build(k)
                            .key("recovery-dest-allow-unknown-checkbox"),
                    );
            }
        }
    }

    gate_col = gate_col.child(
        Button::new(tr(lang, "recovery.scan.recover_selected"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .disabled(!rec.can_export_candidates())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RequestExportRecoveryCandidates);
            })
            .build(k)
            .key("recovery-export-btn"),
    );

    insp_col.child(section_card(
        theme,
        "recovery-export-card",
        tr(lang, "recovery.confirm.export_title"),
        None,
        None,
        None,
        Vec::new(),
        gate_col,
    ))
}

fn render_imaging<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    // 1. Partition Table & Drive Health
    let part_body = if let Some(insp) = &rec.inspection {
        let mut pcol = col().w_full().gap(6.0).child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(neutral_badge(theme, format!("{:?}", insp.drive.scheme)))
                .child(neutral_badge(theme, format!("{:?}", insp.drive.encryption)))
                .child(neutral_badge(
                    theme,
                    if insp.drive.is_ssd == Some(true) {
                        "SSD"
                    } else {
                        "HDD/Image"
                    },
                ))
                .child(neutral_badge(
                    theme,
                    format!("{} sector", insp.drive.sector_size),
                )),
        );
        if let Some(free) = insp.free_bytes_estimate {
            pcol = pcol.child(kv_row(theme, "Est. Free", format_bytes(free), true));
        }
        for p in &insp.partitions {
            pcol = pcol.child(render_partition_row(theme, p));
        }
        pcol
    } else {
        empty_state(
            theme,
            "recovery-partitions-empty",
            tr(lang, "recovery.imaging.partitions"),
            "Select a drive or disk image in Deep Scan to inspect its partition table.",
        )
    };

    let part_card = section_card(
        theme,
        "recovery-partitions-card",
        tr(lang, "recovery.imaging.partitions"),
        None,
        None,
        None,
        Vec::new(),
        part_body,
    );

    // 2. Byte-for-Byte Disk Imaging
    let mut img_col = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                TextInput::new(&state.widgets.recovery_image_dest_edit)
                    .placeholder(tr(lang, "recovery.imaging.dest_placeholder"))
                    .width(Some(300.0))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_image_dest_edit)
                    .on_submit(move |s: &mut S, tx: &mut Tx| {
                        let raw = s
                            .gui()
                            .widgets
                            .recovery_image_dest_edit
                            .text
                            .trim()
                            .to_string();
                        if !raw.is_empty() {
                            dispatch(s, tx, GuiAction::SetRecoveryImageDest(PathBuf::from(raw)));
                        }
                    })
                    .build(k)
                    .key("recovery-image-dest-input"),
            )
            .child(
                Button::new("Save .img...")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PickSaveDiskImage);
                    })
                    .build(k)
                    .key("recovery-image-save-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.imaging.resume_map"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::PickFile(FilePickTarget::RecoveryDiskImageResumeMap),
                        );
                    })
                    .build(k)
                    .key("recovery-image-resume-map-btn"),
            ),
    );

    if let Some(map_path) = &rec.image_resume_map_path {
        img_col = img_col.child(
            row()
                .key("recovery-image-resume-map-row")
                .w_full()
                .gap(8.0)
                .center_y()
                .child(neutral_badge(
                    theme,
                    format!("Resume map: {}", map_path.display()),
                ))
                .child(
                    Button::new("Clear Map")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoveryImageMapPath(None));
                        })
                        .build(k)
                        .key("recovery-image-resume-map-clear-btn"),
                ),
        );
    }

    if let Some(chk) = rec.current_image_dest_check() {
        match chk {
            DestinationCheck::Separate => {
                img_col = img_col.child(status_pill(
                    theme,
                    "Safe separate image destination verified",
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ));
            }
            DestinationCheck::SameDrive { reason } => {
                img_col = img_col.child(safety_banner(
                    theme,
                    "recovery-image-same-drive-banner",
                    format!(
                        "{} ({reason})",
                        tr(lang, "recovery.warn.same_drive_blocked")
                    ),
                    true,
                ));
            }
            DestinationCheck::Unknown { reason } => {
                img_col = img_col
                    .child(safety_banner(
                        theme,
                        "recovery-image-unknown-banner",
                        format!(
                            "{} ({reason})",
                            tr(lang, "recovery.warn.unknown_drive_confirm")
                        ),
                        false,
                    ))
                    .child(
                        Checkbox::new(rec.image_allow_unknown_dest)
                            .label("I confirm disk image path is on a separate volume")
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleRecoveryImageAllowUnknownDest);
                            })
                            .build(k),
                    );
            }
        }
    }

    img_col = img_col.child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .child(
                Button::new(tr(lang, "recovery.imaging.create"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(!rec.can_start_imaging())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StartRecoveryDiskImage);
                    })
                    .build(k)
                    .key("recovery-create-image-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.scan.run_background"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(
                        !rec.can_start_imaging()
                            || !matches!(
                                state.runtime_info.mode,
                                broomie_core::BackendMode::Daemon { .. }
                            ),
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SubmitRecoveryImageBackgroundJob);
                    })
                    .build(k)
                    .key("recovery-bg-image-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.scan.cancel"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(!rec.imaging)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CancelRecoveryDiskImage);
                    })
                    .build(k)
                    .key("recovery-cancel-image-btn"),
            ),
    );

    if let Some(prog) = &rec.image_progress {
        let pct = if prog.total_bytes > 0 {
            Some((prog.bytes_done as f32 / prog.total_bytes as f32).clamp(0.0, 1.0))
        } else {
            None
        };
        img_col = img_col.child(
            col()
                .key("recovery-image-progress")
                .w_full()
                .gap(4.0)
                .child(
                    text(format!(
                        "{} / {} • {}: {}",
                        format_bytes(prog.bytes_done),
                        format_bytes(prog.total_bytes),
                        tr(lang, "recovery.imaging.bad_sectors"),
                        format_bytes(prog.bytes_unreadable)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                )
                .child(Progress::new(pct).build(k)),
        );
    }
    if let Some(sum) = &rec.image_summary {
        img_col = img_col.child(kv_row(
            theme,
            "Last Disk Image",
            format!(
                "{} ({} written, {} bad ranges)",
                sum.image_path.display(),
                format_bytes(sum.bytes_written),
                sum.bad_ranges.len()
            ),
            true,
        ));
    }

    let imaging_card = section_card(
        theme,
        "recovery-imaging-card",
        tr(lang, "recovery.imaging.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        img_col,
    );

    // 3. Saved Sessions
    let sess_body = if rec.sessions.is_empty() {
        empty_state(
            theme,
            "recovery-sessions-empty",
            tr(lang, "recovery.sessions.title"),
            tr(lang, "recovery.sessions.empty"),
        )
    } else {
        let mut scol = col().w_full().gap(6.0);
        for sess in &rec.sessions {
            let sid_load = sess.id.clone();
            let sid_resume = sess.id.clone();
            let sid_del = sess.id.clone();
            scol = scol.child(
                row()
                    .key(format!("recovery-session-row-{}", sess.id))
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
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(format!(
                                    "{} ({}) • {}",
                                    sess.source_path, sess.filesystem, sess.scan_mode
                                ))
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate(),
                            )
                            .child(
                                text(format!(
                                    "Status: {} • {} candidate(s) • {} bad ranges",
                                    sess.status,
                                    sess.candidate_count,
                                    sess.bad_ranges.len()
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.load"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::LoadRecoverySession(sid_load.clone()));
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.resume"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ResumeRecoverySession(sid_resume.clone()),
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.delete"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDeleteRecoverySession(sid_del.clone()),
                                );
                            })
                            .build(k),
                    ),
            );
        }
        scol
    };

    let sessions_card = section_card(
        theme,
        "recovery-sessions-card",
        tr(lang, "recovery.sessions.title"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoverySessions);
                })
                .build(k),
        ],
        sess_body,
    );

    // 4. Sector Hex Viewer
    let hex_dump = format_sector_hex_dump(rec.sector_hex_offset, &rec.sector_hex_bytes);
    let hex_body = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&state.widgets.recovery_hex_offset_edit)
                        .placeholder("Offset bytes (e.g. 0, 512)...")
                        .width(Some(180.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_hex_offset_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            if let Ok(off) = s
                                .gui()
                                .widgets
                                .recovery_hex_offset_edit
                                .text
                                .trim()
                                .parse::<u64>()
                            {
                                dispatch(s, tx, GuiAction::SetRecoveryHexOffset(off));
                            }
                        })
                        .build(k)
                        .key("recovery-hex-offset-input"),
                )
                .child(
                    Button::new("Prev 512B")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(rec.selected_source_path.is_none() || rec.sector_hex_offset == 0)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StepRecoveryHexSector(-1));
                        })
                        .build(k)
                        .key("recovery-hex-prev-btn"),
                )
                .child(
                    Button::new("Next 512B")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(rec.selected_source_path.is_none())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StepRecoveryHexSector(1));
                        })
                        .build(k)
                        .key("recovery-hex-next-btn"),
                )
                .child(neutral_badge(
                    theme,
                    format!(
                        "Offset 0x{:x} ({})",
                        rec.sector_hex_offset, rec.sector_hex_offset
                    ),
                )),
        )
        .child(
            col()
                .key("recovery-hex-dump")
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(if hex_dump.is_empty() {
                        "No sector bytes loaded. Select a drive or disk image to inspect sector 0."
                    } else {
                        &hex_dump
                    })
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .wrap(),
                ),
        );

    let hex_card = section_card(
        theme,
        "recovery-hex-card",
        tr(lang, "recovery.imaging.hex_viewer"),
        None,
        None,
        None,
        Vec::new(),
        hex_body,
    );

    col()
        .key("recovery-tab-imaging")
        .w_full()
        .gap(12.0)
        .child(part_card)
        .child(imaging_card)
        .child(sessions_card)
        .child(hex_card)
}

fn render_partition_row(theme: &BroomieTheme, p: &PartitionEntry) -> El {
    let k = &theme.kit;
    row()
        .key(format!("recovery-part-row-{}", p.index))
        .w_full()
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.xs)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(neutral_badge(theme, format!("#{}", p.index)))
        .child(
            col()
                .grow(1.0)
                .shrink()
                .gap(2.0)
                .child(
                    text(format!(
                        "{} — {}",
                        p.name.as_deref().unwrap_or("Partition"),
                        p.type_name
                    ))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .truncate(),
                )
                .child(
                    text(format!(
                        "offset 0x{:x} • fs: {}",
                        p.start_offset,
                        p.filesystem_hint.as_deref().unwrap_or("unknown")
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                ),
        )
        .child(
            text(format_bytes(p.size_bytes))
                .font(k.ty.mono)
                .color(k.c.text_muted),
        )
}

fn safety_banner(
    theme: &BroomieTheme,
    key: impl Into<String>,
    msg: impl Into<String>,
    danger: bool,
) -> El {
    let k = &theme.kit;
    let role = if danger { k.c.danger } else { k.c.warning };
    let text_msg = msg.into();
    row()
        .key(key.into())
        .role("status")
        .label(text_msg.clone())
        .w_full()
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(role.bg)
        .border(1.0, role.border)
        .child(text(text_msg).font(k.ty.small_medium).color(role.fg).wrap())
}

fn recoverability_badge(theme: &BroomieTheme, lang: Language, rec: Recoverability) -> El {
    let k = &theme.kit;
    let (label, fg, bg, border) = match rec {
        Recoverability::High => (
            tr(lang, "recovery.score.high").to_string(),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        Recoverability::Partial { intact_pct } => (
            format!("{} ({intact_pct}%)", tr(lang, "recovery.score.partial")),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
        Recoverability::Overwritten => (
            tr(lang, "recovery.score.overwritten").to_string(),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ),
        Recoverability::TrimSuspected => (
            tr(lang, "recovery.score.trim_suspected").to_string(),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
        Recoverability::Unverified => (
            tr(lang, "recovery.score.unverified").to_string(),
            k.c.text_muted,
            k.c.layer_02,
            k.c.border_base,
        ),
    };
    status_pill(theme, label, fg, bg, border)
}
