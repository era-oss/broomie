//! Reusable cards, badges, key-value inspector rows, empty states, and Deletion Mode bar.

use broomie_core::cleaners::RiskLevel;
use broomie_core::{DeletionMode, Language};
use broomie_i18n::tr;
use rune::{Color, El, Icon, Tx, col, el, row, spacer, text};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, Card, ControlSize, Divider, SegmentedControl,
    glyphs,
};

use crate::state::{GuiAction, format_risk_level};
use crate::theme::BroomieTheme;

/// Renders a themed section card with an optional left accent bar and header action.
pub fn section_card(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    subtitle: Option<String>,
    accent: Option<Color>,
    icon: Option<&'static Icon>,
    actions: Vec<El>,
    body: El,
) -> El {
    let k = &theme.kit;
    let mut card = Card::new().title(title, icon);
    if let Some(c) = accent {
        card = card.accent(c);
    }
    if let Some(desc) = subtitle {
        card = card.description(desc);
    }
    for act in actions {
        card = card.action(act);
    }
    card = card.child(body);
    el().key(key.to_string())
        .w_full()
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(card.build(k))
}

/// Renders a compact KPI metric card with accessible label.
pub fn metric_tile(
    theme: &BroomieTheme,
    key: &str,
    title: &str,
    value: impl Into<String>,
    detail: impl Into<String>,
    accent: Option<Color>,
) -> El {
    let k = &theme.kit;
    let value = value.into();
    let detail = detail.into();
    let accent_color = accent.unwrap_or(k.c.text_base);
    col()
        .key(key.to_string())
        .role("group")
        .label(format!("{title}: {value} ({detail})"))
        .grow(1.0)
        .min_w(160.0)
        .padding(12.0)
        .gap(4.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(text(title).font(k.ty.small_medium).color(k.c.text_muted))
        .child(text(value).font(k.ty.body_medium).color(accent_color))
        .child(text(detail).font(k.ty.small).color(k.c.text_faint).wrap())
}

/// Renders a colored status badge pill.
pub fn status_pill(
    theme: &BroomieTheme,
    label: impl Into<String>,
    fg: Color,
    bg: Color,
    border: Color,
) -> El {
    let k = &theme.kit;
    let label = label.into();
    row()
        .role("status")
        .label(label.clone())
        .h(20.0)
        .px(8.0)
        .center()
        .radius(k.radius.xs)
        .fill(bg)
        .border(1.0, border)
        .child(text(label).font(k.ty.small_medium).color(fg).a11y_hidden())
}

/// Renders a risk level pill (`Safe` / `Moderate` / `Caution`).
pub fn risk_badge(theme: &BroomieTheme, risk: RiskLevel) -> El {
    let k = &theme.kit;
    let role = match risk {
        RiskLevel::Safe => k.c.success,
        RiskLevel::Moderate => k.c.warning,
        RiskLevel::Caution => k.c.danger,
    };
    status_pill(
        theme,
        format_risk_level(risk),
        role.fg,
        role.bg,
        role.border,
    )
}

/// Renders a standard `rune_kit::Badge`.
pub fn neutral_badge(theme: &BroomieTheme, label: impl Into<String>) -> El {
    Badge::new(label)
        .variant(BadgeVariant::Neutral)
        .standard()
        .build(&theme.kit)
}

/// Renders a key-value detail row inside an inspector pane.
pub fn kv_row(theme: &BroomieTheme, label: &str, value: impl Into<String>, mono: bool) -> El {
    let k = &theme.kit;
    let val = value.into();
    let font = if mono { k.ty.mono } else { k.ty.body };
    row()
        .role("group")
        .label(format!("{label}: {val}"))
        .w_full()
        .gap(12.0)
        .items_start()
        .child(
            el().w(130.0)
                .child(text(label).font(k.ty.small_medium).color(k.c.text_muted)),
        )
        .child(
            el().grow(1.0)
                .shrink()
                .child(text(val).font(font).color(k.c.text_base).wrap()),
        )
}

/// Renders a copyable command snippet box with a Copy button.
pub fn copyable_command_box<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    command: &str,
    toast_msg: &str,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let cmd_owned = command.to_string();
    let toast_owned = toast_msg.to_string();
    row()
        .key(key.to_string())
        .w_full()
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            el().grow(1.0)
                .shrink()
                .child(text(command).font(k.ty.mono).color(k.c.text_base).wrap()),
        )
        .child(
            Button::new("Copy")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .icon(&glyphs::COPY)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            text: cmd_owned.clone(),
                            toast_message: toast_owned.clone(),
                        },
                    );
                })
                .build(k),
        )
}

/// Renders an empty-state placeholder panel.
pub fn empty_state(theme: &BroomieTheme, key: &str, title: &str, hint: &str) -> El {
    let k = &theme.kit;
    col()
        .key(key.to_string())
        .w_full()
        .padding(24.0)
        .gap(6.0)
        .center()
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
        .child(text(hint).font(k.ty.body).color(k.c.text_muted).wrap())
}

/// Renders the shared 4-way Deletion Mode selector bar (`Dry-Run`, `Trash`, `Permanent`, `Shred`).
pub fn deletion_mode_bar<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let modes = [
        DeletionMode::DryRun,
        DeletionMode::Trash,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ];
    let labels = [
        tr(lang, "delete_mode.dry_run"),
        tr(lang, "delete_mode.trash"),
        tr(lang, "delete_mode.permanent"),
        tr(lang, "delete_mode.shred"),
    ];
    let selected = modes.iter().position(|&m| m == current);

    let mut wrap = row()
        .key("deletion-mode-bar")
        .gap(10.0)
        .center_y()
        .child(
            text(tr(lang, "delete_mode.label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            SegmentedControl::new(&labels, selected)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&mode) = modes.get(idx) {
                        dispatch(s, tx, GuiAction::SetDeletionMode(mode));
                    }
                })
                .build(k),
        );

    if matches!(current, DeletionMode::Permanent | DeletionMode::Shred) {
        wrap = wrap.child(status_pill(
            theme,
            tr(lang, "delete_mode.auto_reset_note"),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ));
    }
    wrap
}

/// Renders a horizontal divider using the kit's tokens.
pub fn h_divider(theme: &BroomieTheme) -> El {
    Divider::horizontal().build(&theme.kit)
}

/// Renders a flexible spacer.
pub fn flex_spacer() -> El {
    spacer()
}
