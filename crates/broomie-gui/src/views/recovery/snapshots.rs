use broomie_core::Language;
use broomie_i18n::tr;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize};

use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card};
use crate::state::{
    FolderPickTarget, GuiAction, GuiState, RecoveryInspectorTarget, format_bytes,
    format_snapshot_provider,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_snapshots<S: GuiHost>(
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
            let sid_inspect = snap.id.clone();
            let active = rec.selected_snapshot_id.as_deref() == Some(snap.id.as_str());
            left_col = left_col.child(
                row()
                    .key(format!("recovery-snapshot-item-{idx}"))
                    .role("button")
                    .label(format!(
                        "{} ({})",
                        snap.name,
                        format_snapshot_provider(snap.provider)
                    ))
                    .focusable(true)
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
                        dispatch(
                            s,
                            tx,
                            GuiAction::InspectRecoveryItem(RecoveryInspectorTarget::Snapshot(
                                sid_inspect.clone(),
                            )),
                        );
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
                                text(format!(
                                    "{} • {}",
                                    format_snapshot_provider(snap.provider),
                                    snap.volume
                                ))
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
                match lang {
                    Language::En => "Provider",
                    Language::Vi => "Nhà cung cấp",
                },
                format_snapshot_provider(snap.provider),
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

    col()
        .key("recovery-tab-snapshots")
        .w_full()
        .gap(12.0)
        .child(readonly_banner)
        .child(
            col()
                .w_full()
                .max_h(520.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(left_col),
        )
        .child(insp_card)
}
