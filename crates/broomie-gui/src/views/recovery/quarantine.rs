//! Encrypted Quarantine Vault sub-tab inside Hub 4 (`Recovery`).
//!
//! Lists encrypted `.bqv` quarantine blobs (`chacha20-poly1305` + `blake3`) with
//! dry-run restore, decrypt & restore (via ConfirmModal), and permanent purge
//! (via danger ConfirmModal). Strictly separated from `Clean`.

use std::path::PathBuf;

use broomie_core::Language;
use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{
    callout_banner, empty_state, neutral_badge, section_card, status_pill,
};
use crate::state::{GuiAction, GuiListKind, GuiState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar_with_page_size;
use crate::widgets::GuiHost;

/// Renders the Encrypted Quarantine Vault (`RecoverySubTab::QuarantineVault`) panel.
pub(super) fn render_quarantine_vault<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshQuarantineEntries);
        })
        .build(k)
        .key("quarantine-refresh-btn");

    let crypto_badges = row()
        .key("quarantine-crypto-badges")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .child(neutral_badge(theme, tr(lang, "quarantine.aead_badge")))
        .child(neutral_badge(theme, tr(lang, "quarantine.blake3_verified")));

    let mut body = col()
        .w_full()
        .gap(10.0)
        .child(
            text(tr(lang, "quarantine.subtitle"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(crypto_badges);

    if let Some(res) = &state.last_quarantine_restore {
        body = body.child(callout_banner(
            theme,
            "quarantine-last-restore",
            tr(lang, "quarantine.title"),
            tr_fmt(
                lang,
                "gui_m.rec.quarantine_last_restore",
                &[
                    ("id", &res.entry_id),
                    ("dest", &res.destination.display().to_string()),
                    (
                        "dry",
                        if res.dry_run {
                            tr(lang, "recovery.tag_dry_run")
                        } else {
                            ""
                        },
                    ),
                ],
            ),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
            Vec::new(),
        ));
    }

    if state.quarantine_entries.is_empty() {
        body = body.child(empty_state(
            theme,
            "quarantine-empty",
            tr(lang, "quarantine.title"),
            tr(lang, "quarantine.empty"),
        ));
    } else {
        let (start, end, pager) = pagination_bar_with_page_size(
            theme,
            "recovery-quarantine",
            GuiListKind::RecoveryQuarantine,
            state.quarantine_entries.len(),
            25,
            state,
            dispatch,
        );
        for (idx, entry) in state.quarantine_entries[start..end].iter().enumerate() {
            let status_key = match entry.status.as_str() {
                "restored" => "quarantine.status_restored",
                "purged" => "quarantine.status_purged",
                _ => "quarantine.status_quarantined",
            };
            let status_role = match entry.status.as_str() {
                "restored" => k.c.success,
                "purged" => k.c.info,
                _ => k.c.warning,
            };
            let is_quarantined = entry.status == "quarantined";
            let entry_id_dry = entry.id.clone();
            let orig_dry = PathBuf::from(&entry.original_path);
            let sz_dry = entry.size_bytes;

            let entry_id_restore = entry.id.clone();
            let orig_restore = PathBuf::from(&entry.original_path);
            let sz_restore = entry.size_bytes;

            let entry_id_purge = entry.id.clone();
            let sz_purge = entry.size_bytes;

            let mut actions = row().gap(6.0).flex_wrap().center_y();
            if is_quarantined {
                actions = actions
                    .child(
                        Button::new(tr(lang, "delete_mode.dry_run"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestRestoreQuarantinedFile {
                                        entry_id: entry_id_dry.clone(),
                                        original_path: orig_dry.clone(),
                                        dest_override: None,
                                        size_bytes: sz_dry,
                                        dry_run: true,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("quarantine-dry-restore-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "quarantine.restore_btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .disabled(state.backend_read_only)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestRestoreQuarantinedFile {
                                        entry_id: entry_id_restore.clone(),
                                        original_path: orig_restore.clone(),
                                        dest_override: None,
                                        size_bytes: sz_restore,
                                        dry_run: false,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("quarantine-restore-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "quarantine.purge_btn"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .disabled(state.backend_read_only)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestPurgeQuarantinedFile {
                                        entry_id: entry_id_purge.clone(),
                                        size_bytes: sz_purge,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("quarantine-purge-{idx}")),
                    );
            }

            let card = col()
                .key(format!("quarantine-entry-{idx}"))
                .w_full()
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(status_pill(
                            theme,
                            tr(lang, status_key),
                            status_role.fg,
                            status_role.bg,
                            status_role.border,
                        ))
                        .child(neutral_badge(theme, &entry.rule_id))
                        .child(neutral_badge(theme, &entry.severity))
                        .child(neutral_badge(
                            theme,
                            format_bytes_localized(lang, entry.size_bytes),
                        ))
                        .child(spacer())
                        .child(actions),
                )
                .child(
                    text(&entry.original_path)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_base)
                        .truncate(),
                )
                .child(
                    text(format!(
                        "{} · {} · BLAKE3 {}",
                        entry.reason,
                        entry.cipher_suite,
                        entry.blake3_hex.chars().take(16).collect::<String>(),
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate(),
                );
            body = body.child(card);
        }
        if let Some(pager_el) = pager {
            body = body.child(pager_el);
        }
    }

    section_card(
        theme,
        "recovery-quarantine-vault-card",
        tr(lang, "quarantine.title"),
        None,
        Some(k.c.warning.fg),
        Some(&glyphs::LOCK),
        vec![refresh_btn],
        body,
    )
}
