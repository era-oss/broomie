use broomie_core::Language;
use broomie_core::recovery::SnapperChangeKind;
use broomie_i18n::{tr, tr_fmt};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, TextInput};

use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card, status_pill};
use crate::state::{
    FolderPickTarget, GuiAction, GuiListKind, GuiState, RecoveryInspectorTarget,
    format_bytes_localized, format_snapshot_provider_localized,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar_with_page_size;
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
                        format_snapshot_provider_localized(lang, snap.provider)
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
                                    format_snapshot_provider_localized(lang, snap.provider),
                                    snap.volume
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate(),
                            ),
                    )
                    .child(neutral_badge(
                        theme,
                        tr(lang, "recovery.snapshots.read_only_badge"),
                    )),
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
                    Button::new(tr(lang, "recovery.snapshots.up_btn"))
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
        let (start, end, pager) = pagination_bar_with_page_size(
            theme,
            "recovery-snapshots",
            GuiListKind::RecoverySnapshots,
            rec.snapshot_entries.len(),
            50,
            state,
            dispatch,
        );
        for (idx, entry) in rec.snapshot_entries[start..end].iter().enumerate() {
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
                    tr(lang, "recovery.snapshots.dir_tag").to_string()
                } else {
                    format_bytes_localized(lang, entry.size_bytes)
                })
                .font(k.ty.mono)
                .color(k.c.text_muted),
            );
            dir_list = dir_list.child(item_row);
        }
        if let Some(pager_el) = pager {
            dir_list = dir_list.child(pager_el);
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
        .unwrap_or_else(|| tr(lang, "recovery.snapshots.select_dest").to_string());
    let snap_sel = rec
        .selected_snapshot_id
        .as_ref()
        .and_then(|id| rec.snapshots.iter().find(|s| &s.id == id));

    let mut insp_col = col().w_full().gap(8.0);
    if let Some(snap) = snap_sel {
        insp_col = insp_col
            .child(kv_row(
                theme,
                tr(lang, "recovery.snapshots.snapshot_label"),
                &snap.name,
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.sort.provider"),
                format_snapshot_provider_localized(lang, snap.provider),
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.detail.volume"),
                &snap.volume,
                true,
            ));
        if !snap.root_path.as_os_str().is_empty() {
            insp_col = insp_col.child(kv_row(
                theme,
                tr(lang, "gui.detail.root"),
                snap.root_path.display().to_string(),
                true,
            ));
        }
    }
    insp_col = insp_col
        .child(kv_row(
            theme,
            tr(lang, "recovery.snapshots.dest_label"),
            dest_text,
            true,
        ))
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

    let mut root_col = col()
        .key("recovery-tab-snapshots")
        .w_full()
        .gap(12.0)
        .child(super::backup_audit::render_backup_readiness_card(
            state, theme, dispatch,
        ))
        .child(crate::components::inspector::canonical_jump_chip_bar(
            theme,
            "recovery-audit-chain-jump-card",
            tr(lang, "gui_m.audit.chain_title"),
            tr(lang, "gui.jump.audit_chain_hint"),
            tr(lang, "gui.jump.open_audit_radar"),
            "recovery-audit-chain-jump-btn",
            GuiAction::navigate_with_context(
                crate::state::GuiSection::JunkRadar,
                crate::state::GuiNavContext::default().with_subview(
                    crate::state::GuiSubViewTarget::Radar(crate::state::RadarSubView::Audit),
                ),
            ),
            dispatch,
        ))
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
        .child(insp_card);
    for snap_ref in state.audit_snapshot_refs.values().take(8) {
        root_col = root_col.child(super::backup_audit::render_snapshot_ref_rollback_row(
            theme, lang, snap_ref, dispatch,
        ));
    }
    root_col = root_col.child(render_unified_snapshot_history_card(
        state, theme, lang, dispatch,
    ));
    if state.ui_mode.is_power() {
        root_col = root_col.child(render_snapper_diff_rollback_card(
            state, theme, lang, dispatch,
        ));
    }
    root_col
}

fn render_snapper_diff_rollback_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let rollback_target_id = rec
        .snapper_post_id_draft
        .trim()
        .parse::<u64>()
        .ok()
        .or_else(|| rec.snapper_pre_id_draft.trim().parse::<u64>().ok());
    let can_diff = !rec.snapper_config_name.trim().is_empty()
        && rec.snapper_pre_id_draft.trim().parse::<u64>().is_ok()
        && rec.snapper_post_id_draft.trim().parse::<u64>().is_ok();

    let cfg_name = rec.snapper_config_name.clone();
    let cfg_name_dry = rec.snapper_config_name.clone();

    let mut body = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                el().w(140.0).child(
                    TextInput::new(&state.v14_edits.snapper_config)
                        .placeholder(tr(lang, "recovery.snapper.config_placeholder"))
                        .label(tr(lang, "recovery.snapper.config_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.snapper_config)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.snapper_config.text.clone();
                            dispatch(s, tx, GuiAction::SetSnapperConfigName(val));
                        })
                        .build(k)
                        .key("recovery-snapper-config-input"),
                ),
            )
            .child(
                el().w(90.0).child(
                    TextInput::new(&state.v14_edits.snapper_pre_id)
                        .placeholder(tr(lang, "recovery.snapper.pre_id_placeholder"))
                        .label(tr(lang, "recovery.snapper.pre_id_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.snapper_pre_id)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.snapper_pre_id.text.clone();
                            dispatch(s, tx, GuiAction::SetSnapperPreIdDraft(val));
                        })
                        .build(k)
                        .key("recovery-snapper-pre-input"),
                ),
            )
            .child(
                el().w(90.0).child(
                    TextInput::new(&state.v14_edits.snapper_post_id)
                        .placeholder(tr(lang, "recovery.snapper.post_id_placeholder"))
                        .label(tr(lang, "recovery.snapper.post_id_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.snapper_post_id)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.snapper_post_id.text.clone();
                            dispatch(s, tx, GuiAction::SetSnapperPostIdDraft(val));
                        })
                        .build(k)
                        .key("recovery-snapper-post-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "snapper.diff_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!can_diff)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DiffSnapperSnapshots);
                    })
                    .build(k)
                    .key("recovery-snapper-diff-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.confirm.dry_run"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(rollback_target_id.is_none())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        if let Some(id) = rollback_target_id {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestRollbackSnapperSnapshot {
                                    config_name: cfg_name_dry.clone(),
                                    snapshot_id: id,
                                    dry_run: true,
                                },
                            );
                        }
                    })
                    .build(k)
                    .key("recovery-snapper-rollback-dry-btn"),
            )
            .child(
                Button::new(tr(lang, "snapper.rollback_btn"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(rollback_target_id.is_none())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        if let Some(id) = rollback_target_id {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestRollbackSnapperSnapshot {
                                    config_name: cfg_name.clone(),
                                    snapshot_id: id,
                                    dry_run: false,
                                },
                            );
                        }
                    })
                    .build(k)
                    .key("recovery-snapper-rollback-btn"),
            ),
    );

    if let Some(diff) = &rec.snapper_diff_report {
        let mut diff_box = col()
            .key("recovery-snapper-diff-report")
            .w_full()
            .padding(8.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .child(status_pill(
                        theme,
                        tr_fmt(
                            lang,
                            "snapper.created",
                            &[("count", &diff.created_count.to_string())],
                        ),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ))
                    .child(status_pill(
                        theme,
                        tr_fmt(
                            lang,
                            "snapper.deleted",
                            &[("count", &diff.deleted_count.to_string())],
                        ),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ))
                    .child(status_pill(
                        theme,
                        tr_fmt(
                            lang,
                            "snapper.modified",
                            &[("count", &diff.modified_count.to_string())],
                        ),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    )),
            );

        for (idx, entry) in diff.entries.iter().take(20).enumerate() {
            let tag = match entry.kind {
                SnapperChangeKind::Created => "+",
                SnapperChangeKind::Deleted => "-",
                SnapperChangeKind::Modified => "~",
                SnapperChangeKind::PermissionsChanged => "p",
                SnapperChangeKind::TypeChanged => "t",
            };
            diff_box = diff_box.child(
                text(format!("{tag} {}", entry.rel_path.display()))
                    .key(format!("snapper-diff-entry-{idx}"))
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
            );
        }
        body = body.child(diff_box);
    }

    if let Some(res) = &rec.snapper_rollback_result {
        body = body.child(kv_row(
            theme,
            tr(lang, "snapper.rollback_btn"),
            tr_fmt(
                lang,
                "snapper.dry_run_preview",
                &[("cmd", &res.command_preview)],
            ),
            true,
        ));
    }

    section_card(
        theme,
        "recovery-snapper-card",
        tr(lang, "snapper.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn render_unified_snapshot_history_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let can_diff = !rec.unified_diff_base_id.trim().is_empty()
        && !rec.unified_diff_target_id.trim().is_empty();

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    el().w(220.0).shrink().min_w(0.0).child(
                        TextInput::new(&state.v14_edits.snapshot_history_pattern)
                            .placeholder(tr(lang, "recovery.snapshots.history_placeholder"))
                            .label(tr(lang, "recovery.snapshots.history_placeholder"))
                            .width(None)
                            .on_edit(|s: &mut S| {
                                &mut s.gui_mut().v14_edits.snapshot_history_pattern
                            })
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().v14_edits.snapshot_history_pattern.text.clone();
                                dispatch(s, tx, GuiAction::SetSnapshotHistoryPattern(val));
                            })
                            .on_submit(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SearchSnapshotHistory);
                            })
                            .build(k)
                            .key("recovery-snapshot-history-pattern-input"),
                    ),
                )
                .child(
                    Checkbox::new(rec.snapshot_history_regex)
                        .label(tr(lang, "recovery.snapshots.history_regex"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            let next = !s.gui().recovery.snapshot_history_regex;
                            dispatch(s, tx, GuiAction::ToggleSnapshotHistoryRegex(next));
                        })
                        .build(k)
                        .key("recovery-snapshot-history-regex-chk"),
                )
                .child(
                    Button::new(tr(lang, "recovery.snapshots.history_search_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SearchSnapshotHistory);
                        })
                        .build(k)
                        .key("recovery-snapshot-history-search-btn"),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    el().w(160.0).shrink().min_w(0.0).child(
                        TextInput::new(&state.v14_edits.unified_diff_base)
                            .placeholder(tr(lang, "recovery.snapshots.diff_base_placeholder"))
                            .label(tr(lang, "recovery.snapshots.diff_base_placeholder"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.unified_diff_base)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().v14_edits.unified_diff_base.text.clone();
                                dispatch(s, tx, GuiAction::SetUnifiedDiffBase(val));
                            })
                            .build(k)
                            .key("recovery-unified-diff-base-input"),
                    ),
                )
                .child(
                    el().w(160.0).shrink().min_w(0.0).child(
                        TextInput::new(&state.v14_edits.unified_diff_target)
                            .placeholder(tr(lang, "recovery.snapshots.diff_target_placeholder"))
                            .label(tr(lang, "recovery.snapshots.diff_target_placeholder"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.unified_diff_target)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().v14_edits.unified_diff_target.text.clone();
                                dispatch(s, tx, GuiAction::SetUnifiedDiffTarget(val));
                            })
                            .build(k)
                            .key("recovery-unified-diff-target-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "recovery.snapshots.unified_diff_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(!can_diff)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DiffUnifiedSnapshots);
                        })
                        .build(k)
                        .key("recovery-unified-diff-btn"),
                ),
        );

    if let Some(hist) = &rec.snapshot_history_report {
        if hist.versions.is_empty() {
            body = body.child(
                text(tr(lang, "recovery.snapshots.history_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        } else {
            for (idx, ver) in hist.versions.iter().take(12).enumerate() {
                let sid = ver.snapshot_id.clone();
                let rel = ver.rel_path.clone();
                let hash_short = ver
                    .blake3_hex
                    .as_deref()
                    .map(|h| &h[..h.len().min(10)])
                    .unwrap_or("—");
                body = body.child(
                    row()
                        .key(format!("unified-history-ver-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(
                            theme,
                            format_snapshot_provider_localized(lang, ver.provider),
                        ))
                        .child(
                            text(format!(
                                "{} · {} · {} · {hash_short}",
                                ver.snapshot_name,
                                ver.rel_path.display(),
                                format_bytes_localized(lang, ver.size_bytes),
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "recovery.snapshots.restore_one_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RestoreSnapshotHistoryItem {
                                            snapshot_id: sid.clone(),
                                            rel_path: rel.clone(),
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("unified-history-restore-{idx}")),
                        ),
                );
            }
        }
    } else {
        body = body.child(
            text(tr(lang, "recovery.snapshots.history_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if let Some(diff) = &rec.unified_snapshot_diff {
        let mut diff_col = col()
            .key("recovery-unified-snapshot-diff")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .child(status_pill(
                        theme,
                        tr_fmt(
                            lang,
                            "snapper.created",
                            &[("count", &diff.created_count.to_string())],
                        ),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ))
                    .child(status_pill(
                        theme,
                        tr_fmt(
                            lang,
                            "snapper.modified",
                            &[("count", &diff.modified_count.to_string())],
                        ),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ))
                    .child(status_pill(
                        theme,
                        tr_fmt(
                            lang,
                            "snapper.deleted",
                            &[("count", &diff.deleted_count.to_string())],
                        ),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    )),
            );
        for (idx, entry) in diff.entries.iter().take(15).enumerate() {
            let tag = match entry.kind {
                SnapperChangeKind::Created => "+",
                SnapperChangeKind::Deleted => "-",
                SnapperChangeKind::Modified => "~",
                SnapperChangeKind::PermissionsChanged => "p",
                SnapperChangeKind::TypeChanged => "t",
            };
            diff_col = diff_col.child(
                text(format!("{tag} {}", entry.rel_path.display()))
                    .key(format!("unified-diff-entry-{idx}"))
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        }
        body = body.child(diff_col);
    }

    section_card(
        theme,
        "recovery-unified-snapshot-history-card",
        tr(lang, "recovery.snapshots.history_title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}
