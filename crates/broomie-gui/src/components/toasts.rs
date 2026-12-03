//! Floating toast notification region rendered inside `rune_kit::root` overlays.

use broomie_core::Language;
use broomie_i18n::tr;
use rune::{El, Tx, col, icon, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, ToastRegion, glyphs,
};

use crate::state::{GuiAction, GuiState, GuiToastLevel};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the active floating toasts into a `rune_kit::ToastRegion`, or `None` when empty.
pub fn render_toast_region<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.toasts.is_empty() {
        return None;
    }

    let k = &theme.kit;
    let mut region = ToastRegion::new();
    for toast in &state.toasts {
        let id = toast.id;
        let title = if toast.repeat_count > 1 {
            format!(
                "[{}] {} (x{})",
                toast.source, toast.message, toast.repeat_count
            )
        } else {
            format!("[{}] {}", toast.source, toast.message)
        };
        let accent = match toast.level {
            GuiToastLevel::Info => k.c.info.fg,
            GuiToastLevel::Success => k.c.success.fg,
            GuiToastLevel::Warn => k.c.warning.fg,
            GuiToastLevel::Error => k.c.danger.fg,
        };

        let mut content = col()
            .grow(1.0)
            .shrink()
            .gap(4.0)
            .child(text(title).font(k.ty.ui_medium).color(k.c.text_base).wrap());
        if let Some(detail) = &toast.detail {
            content = content.child(text(detail).font(k.ty.small).color(k.c.text_muted).wrap());
        }

        let card = col()
            .key(format!("toast-{id}"))
            .role("status")
            .w(340.0)
            .padding(12.0)
            .gap(8.0)
            .radius(k.radius.md)
            .fill(k.c.layer_01)
            .border(1.0, accent.alpha(0.55))
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .items_start()
                    .child(icon(&glyphs::SPARKLE, 16.0).color(accent))
                    .child(content)
                    .child(
                        IconButton::new(k.glyph.close)
                            .variant(IconButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .label(tr(lang, "gui.modal.btn_close"))
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DismissToast(id));
                            })
                            .build(k)
                            .key(format!("toast-dismiss-{id}")),
                    ),
            )
            .child(
                row().w_full().gap(8.0).child(
                    Button::new(tr(lang, "nav.section.logs"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenLogsFromToast(id));
                        })
                        .build(k)
                        .key(format!("toast-open-logs-{id}")),
                ),
            );

        region = region.toast(card);
    }

    Some(region.build(k).key("toast-stack"))
}
