use broomie_core::Language;
use broomie_core::recovery::{DestinationCheck, PreviewKind, Recoverability, ValidationLevel};
use broomie_i18n::{tr, tr_args, tr_plural_args};
use rune::{El, SurfaceFit, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress};

use crate::components::inspector::{empty_state, h_divider, kv_row, neutral_badge, status_pill};
use crate::state::{
    FolderPickTarget, GuiAction, GuiState, RecoveryInspectorTarget, RecoverySubTab,
    format_bytes_localized, format_recoverability, format_snapshot_provider_localized,
    format_validation_level,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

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

pub(super) fn render_recovery_inspector<S: GuiHost>(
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
                        format_bytes_localized(lang, cand.size_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui.detail.offset_extents"),
                        tr_plural_args(
                            lang,
                            "gui_p.offset_extents",
                            cand.extents.len(),
                            &[
                                &format!("{:x}", cand.offset),
                                &broomie_i18n::format_number(lang, cand.extents.len()),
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

                // Real Thumbnail / Rich Text Snippet / Hex Dump Preview (supports Live Preview during active scan)
                if let Some(prev) = &rec.preview
                    && prev.candidate_id == cid
                {
                    let mut prev_hdr = row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            text(tr(lang, "recovery.inspector.preview"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted),
                        );
                    if rec.scanning {
                        prev_hdr = prev_hdr.child(
                            status_pill(
                                theme,
                                tr(lang, "recovery.preview.live_badge"),
                                k.c.info.fg,
                                k.c.info.bg,
                                k.c.info.border,
                            )
                            .key("recovery-inspector-live-preview-badge"),
                        );
                    }
                    let mut prev_box = col()
                        .key("recovery-inspector-preview-box")
                        .w_full()
                        .min_w(0.0)
                        .padding(8.0)
                        .gap(6.0)
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted)
                        .child(prev_hdr);
                    if let Some(ref note) = prev.note
                        && prev.kind != PreviewKind::Unsupported
                    {
                        prev_box = prev_box.child(
                            text(note)
                                .font(k.ty.small)
                                .color(k.c.info.fg)
                                .wrap()
                                .w_full()
                                .min_w(0.0)
                                .key("recovery-inspector-preview-note"),
                        );
                    }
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
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                            );
                        }
                        PreviewKind::TextSnippet | PreviewKind::HexDump => {
                            prev_box = prev_box.child(
                                text(prev.text.as_deref().unwrap_or(""))
                                    .key("recovery-inspector-preview-text")
                                    .font(k.ty.mono)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            );
                        }
                        PreviewKind::Unsupported => {
                            prev_box =
                                prev_box.child(
                                    text(prev.note.as_deref().unwrap_or_else(|| {
                                        tr(lang, "gui.detail.preview_unavailable")
                                    }))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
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
                    .map(|dt| broomie_i18n::format_datetime(lang, dt))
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
                        format_bytes_localized(lang, item.size_bytes),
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
                        format_bytes_localized(lang, entry.size_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "gui_m.modal.blake3_label"),
                        short_hash,
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "privacy_domains.protected"),
                        broomie_i18n::format_datetime(lang, entry.created_at),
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
                let root_path =
                    (!snap.root_path.as_os_str().is_empty()).then(|| snap.root_path.clone());
                let created_str = snap
                    .created_at
                    .map(|dt| broomie_i18n::format_datetime(lang, dt))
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
                            &[format_snapshot_provider_localized(lang, snap.provider)],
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
                    .children((!snap.root_path.as_os_str().is_empty()).then(|| {
                        kv_row(
                            theme,
                            tr(lang, "gui.detail.root"),
                            snap.root_path.display().to_string(),
                            true,
                        )
                    }))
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
                            .children(root_path.map(|root_path| {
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
                                    .key("recovery-inspector-copy-btn")
                            })),
                    );
            }
        }
        RecoveryInspectorTarget::QuarantineEntry(id) => {
            if let Some(entry) = state.quarantine_entries.iter().find(|q| q.id == id) {
                return col()
                    .key("recovery-inspector-quarantine")
                    .w_full()
                    .gap(8.0)
                    .child(kv_row(
                        theme,
                        tr(lang, "gui_m.modal.id_label"),
                        &entry.id,
                        true,
                    ))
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
                    .child(kv_row(
                        theme,
                        tr(lang, "gui_m.modal.blake3_label"),
                        &entry.blake3_hex,
                        true,
                    ))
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
