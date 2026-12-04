//! Reusable Broomie design-system surfaces (`bento_card`, `grouped_section`, `setting_row`,
//! `callout_banner`, `hub_tabs_bar`), KPI tiles, badges, wrap-safe key-value rows, and
//! Deletion Mode selector bar.

use broomie_core::cleaners::RiskLevel;
use broomie_core::{DeletionMode, Language};
use broomie_i18n::tr;
use rune::{Color, El, Icon, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Divider, glyphs};

use crate::state::{GuiAction, format_risk_level};
use crate::theme::BroomieTheme;

/// Renders a clean Apple/OpenCode-style Bento card surface (`layer_01`, subtle `border_weak`,
/// generous padding, crisp title/subtitle header with optional icon and trailing actions, and
/// zero double borders or noisy vertical accent bars).
pub fn bento_card(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    subtitle: Option<String>,
    accent: Option<Color>,
    title_icon: Option<&'static Icon>,
    actions: Vec<El>,
    body: El,
) -> El {
    let k = &theme.kit;
    let title = title.into();
    let icon_color = accent.unwrap_or(k.c.text_muted);

    let mut title_row = row().gap(8.0).center_y().shrink().min_w(0.0);
    if let Some(ic) = title_icon {
        title_row = title_row.child(
            el().size(18.0, 18.0)
                .center()
                .child(icon(ic, 14.0).color(icon_color))
                .a11y_hidden(),
        );
    }
    title_row = title_row.child(
        text(title.clone())
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate(),
    );

    let mut header_left = col()
        .gap(2.0)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .child(title_row);
    if let Some(desc) = subtitle {
        header_left = header_left.child(
            text(desc)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .items_start()
        .flex_wrap()
        .child(header_left);

    if !actions.is_empty() {
        header = header.child(row().gap(6.0).center_y().flex_wrap().children(actions));
    }

    col()
        .key(key.to_string())
        .role("group")
        .label(title)
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(header)
        .child(el().w_full().min_w(0.0).child(body))
}

/// Backward-compatible alias delegating all legacy `section_card(...)` call sites to our clean
/// [`bento_card`] surface.
#[allow(clippy::too_many_arguments)]
pub fn section_card(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    subtitle: Option<String>,
    accent: Option<Color>,
    title_icon: Option<&'static Icon>,
    actions: Vec<El>,
    body: El,
) -> El {
    bento_card(
        theme, key, title, subtitle, accent, title_icon, actions, body,
    )
}

/// Apple System Settings-style grouped section: muted section heading *above* a clean rounded
/// surface containing rows separated by crisp 1px hairline dividers.
pub fn grouped_section(
    theme: &BroomieTheme,
    key: &str,
    heading: impl Into<String>,
    rows: Vec<El>,
) -> El {
    let k = &theme.kit;
    let heading = heading.into();
    let mut group_box = col()
        .w_full()
        .min_w(0.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak);

    let total = rows.len();
    for (idx, item) in rows.into_iter().enumerate() {
        group_box = group_box.child(item);
        if idx + 1 < total {
            group_box = group_box.child(el().w_full().px(16.0).child(h_divider(theme)));
        }
    }

    col()
        .key(key.to_string())
        .role("group")
        .label(heading.clone())
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(heading)
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .px(4.0),
        )
        .child(group_box)
}

/// Single clean horizontal setting row inside a [`grouped_section`].
pub fn setting_row(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    description: Option<String>,
    control: El,
) -> El {
    let k = &theme.kit;
    let title = title.into();
    let mut left = col().gap(2.0).grow(1.0).shrink().min_w(0.0).child(
        text(title.clone())
            .font(k.ty.ui_medium)
            .color(k.c.text_base)
            .wrap(),
    );
    if let Some(desc) = description {
        left = left.child(
            text(desc)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    row()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .px(16.0)
        .py(12.0)
        .gap(12.0)
        .center_y()
        .flex_wrap()
        .child(left)
        .child(el().shrink().min_w(0.0).child(control))
}

/// Semantic callout banner reserved strictly for real alerts (Low Disk, Smart Care Deferred,
/// Duplicate MCP Storm, Irreversible Deletion Mode, Update Available).
#[allow(clippy::too_many_arguments)]
pub fn callout_banner(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    fg: Color,
    bg: Color,
    border: Color,
    actions: Vec<El>,
) -> El {
    let k = &theme.kit;
    let title = title.into();
    let detail = detail.into();
    let mut inner = row()
        .key(key.to_string())
        .role("status")
        .label(format!("{title}: {detail}"))
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(10.0)
        .gap(12.0)
        .center_y()
        .radius(k.radius.md)
        .fill(bg)
        .border(1.0, border)
        .child(el().w(3.0).h(28.0).radius(2.0).fill(fg).a11y_hidden())
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(text(title).font(k.ty.ui_medium).color(fg).wrap())
                .child(text(detail).font(k.ty.small).color(k.c.text_base).wrap()),
        );
    if !actions.is_empty() {
        inner = inner.child(row().gap(6.0).center_y().children(actions));
    }
    inner
}

/// Renders a sleek, wrap-safe hub navigation tab strip at the top of multi-domain workspaces.
/// Uses compact pill buttons inside a recessed bar so tabs NEVER clip past narrow viewports.
pub fn hub_tabs_bar<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    tabs: &[(&str, bool, GuiAction)],
    trailing: Option<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut tab_strip = row()
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .padding(3.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .flex_wrap();

    for (idx, (label, active, action)) in tabs.iter().enumerate() {
        let act = action.clone();
        let btn = Button::new(*label)
            .variant(if *active {
                ButtonVariant::Neutral
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, act.clone());
            })
            .build(k)
            .key(format!("{key}-tab-{idx}"));
        tab_strip = tab_strip.child(btn);
    }

    let mut bar = row()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(tab_strip);

    if let Some(right) = trailing {
        bar = bar.child(spacer()).child(right);
    }
    bar
}

/// Renders a refined KPI metric tile with clear typographic hierarchy (22px semibold hero metric).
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
        .min_w(165.0)
        .padding(14.0)
        .gap(6.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(text(title).font(k.ty.small_medium).color(k.c.text_muted))
        .child(text(value).font(theme.ty_kpi).color(accent_color))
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
        .radius(k.radius.sm)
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

/// Renders a wrap-safe key-value detail row inside cards and inspector panes.
pub fn kv_row(theme: &BroomieTheme, label: &str, value: impl Into<String>, mono: bool) -> El {
    let k = &theme.kit;
    let val = value.into();
    let font = if mono { k.ty.mono } else { k.ty.body };
    row()
        .role("group")
        .label(format!("{label}: {val}"))
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .items_start()
        .child(
            el().w(118.0)
                .child(text(label).font(k.ty.small_medium).color(k.c.text_muted)),
        )
        .child(
            el().grow(1.0)
                .shrink()
                .min_w(0.0)
                .child(text(val).font(font).color(k.c.text_base).wrap().w_full()),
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
        .min_w(0.0)
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            el().grow(1.0).shrink().min_w(0.0).child(
                text(command)
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            ),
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

/// Renders a calm empty-state placeholder panel.
pub fn empty_state(theme: &BroomieTheme, key: &str, title: &str, hint: &str) -> El {
    let k = &theme.kit;
    col()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .padding(24.0)
        .gap(6.0)
        .center()
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
        .child(text(hint).font(k.ty.small).color(k.c.text_muted).wrap())
}

/// Renders the shared 4-way Deletion Mode selector bar (`Dry-Run`, `Trash`, `Permanent`, `Shred`).
/// Uses compact wrap-safe pill buttons so it fits cleanly inside both wide toolbars and narrow
/// 330px right-hand inspector drawers without horizontal overflow.
pub fn deletion_mode_bar<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let modes = [
        (DeletionMode::DryRun, tr(lang, "delete_mode.dry_run")),
        (DeletionMode::Trash, tr(lang, "delete_mode.trash")),
        (DeletionMode::Permanent, tr(lang, "delete_mode.permanent")),
        (DeletionMode::Shred, tr(lang, "delete_mode.shred")),
    ];

    let mut pills = row()
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .padding(3.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .flex_wrap();

    for (mode, label) in modes {
        let active = mode == current;
        let variant = if active {
            if matches!(mode, DeletionMode::Permanent | DeletionMode::Shred) {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Submit
            }
        } else {
            ButtonVariant::Ghost
        };
        pills = pills.child(
            Button::new(label)
                .variant(variant)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDeletionMode(mode));
                })
                .build(k),
        );
    }

    let mut wrap = row()
        .key("deletion-mode-bar")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "delete_mode.label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(pills);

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
