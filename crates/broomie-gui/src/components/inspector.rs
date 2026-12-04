//! Reusable Broomie design-system surfaces (`bento_card`, `grouped_section`, `setting_row`,
//! `callout_banner`, `hub_tabs_bar`), KPI tiles, badges, wrap-safe key-value rows, and
//! Deletion Mode selector bar.

use broomie_core::cleaners::RiskLevel;
use broomie_core::{DeletionMode, Language};
use broomie_i18n::tr;
use rune::{Color, El, Icon, TextStyle, Tx, col, el, icon, row, spacer, text};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonMetrics, ButtonSkin, ButtonVariant, ControlSize, Divider,
    State, glyphs,
};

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

fn contrast_ratio(a: Color, b: Color) -> f32 {
    let (la, lb) = (a.luminance(), b.luminance());
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

fn best_contrast_ink(bg: Color, preferred: Color, fallback: Color) -> Color {
    if contrast_ratio(bg, preferred) >= contrast_ratio(bg, fallback) {
        preferred
    } else {
        fallback
    }
}

/// Renders a sleek, wrap-safe hub navigation tab strip at the top of multi-domain workspaces.
/// Uses compact pill tabs inside a recessed bar so tabs NEVER clip past narrow viewports, with
/// high-contrast accent fill, border ring, indicator dot, and bold ink on the active tab.
pub fn hub_tabs_bar<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    tabs: &[(&str, bool, GuiAction)],
    trailing: Option<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let m = k
        .metrics
        .button
        .unwrap_or_else(|| ButtonMetrics::kit(k))
        .small;
    let mut tab_strip = row()
        .key(format!("{key}-strip"))
        .role("tablist")
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .padding(3.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .flex_wrap();

    let active_fill = if theme.dark {
        k.c.bg_base.mix(k.c.bg_accent, 0.17)
    } else {
        k.c.layer_01.mix(k.c.bg_accent, 0.18)
    };
    let active_ring =
        k.c.layer_01
            .mix(k.c.bg_accent, if theme.dark { 0.80 } else { 0.74 });
    let active_ink = best_contrast_ink(active_fill, k.c.text_base, k.c.text_inverse);
    let active_font = TextStyle {
        weight: 600.0,
        ..k.ty.small_medium
    };

    for (idx, (label, active, action)) in tabs.iter().enumerate() {
        let act = action.clone();
        let skin = if *active {
            ButtonSkin {
                fill: active_fill,
                sheen: None,
                shadows: Vec::new(),
                ring: Some((1.0, active_ring)),
                hover: k.on(k.c.hover, active_fill),
                pressed: k.on(k.c.pressed, active_fill),
                ink: active_ink,
                icon: k.c.bg_accent,
                disabled_opacity: 0.5,
            }
        } else {
            let mut ghost = ButtonSkin::for_variant(k, ButtonVariant::Ghost);
            ghost.fill = active_fill.alpha(0.0);
            ButtonSkin {
                ink: k.c.text_muted,
                icon: k.c.icon_muted,
                ..ghost
            }
        };

        let mut tab_el = row()
            .key(format!("{key}-tab-{idx}"))
            .role("tab")
            .label(*label)
            .checked(*active)
            .focus_selected(*active)
            .h(m.height)
            .px(m.padding_x)
            .gap(6.0)
            .center()
            .radius(m.radius);
        tab_el = skin.paint(k, tab_el, State::Rest, true);
        if *active {
            tab_el = tab_el.child(
                el().key(format!("{key}-tab-{idx}-dot"))
                    .size(5.0, 5.0)
                    .radius(2.5)
                    .fill(k.c.bg_accent)
                    .a11y_hidden(),
            );
        }
        tab_el = tab_el
            .child(
                text(*label)
                    .key(format!("{key}-tab-{idx}-label"))
                    .font(if *active { active_font } else { k.ty.small })
                    .color(skin.ink)
                    .a11y_hidden(),
            )
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, act.clone());
            });
        tab_strip = tab_strip.child(tab_el);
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

#[cfg(test)]
mod tests {
    use broomie_core::ThemeKind;
    use rune::{Env, Runtime};

    use super::{contrast_ratio, hub_tabs_bar};
    use crate::app::view_gui;
    use crate::preview::build_standalone_preview_state;
    use crate::state::{
        AppsSubView, CleanerCategoryFilter, DevCachesSubView, DiskSubView, GuiAction, GuiSection,
        MonitorSubView, OptimizeSubView, RadarSubView, RecoverySubTab, RiskFilter, SettingsTab,
    };
    use crate::theme::BroomieTheme;

    fn find_element<'a>(els: &'a [rune::ElementInfo], key: &str) -> &'a rune::ElementInfo {
        let Some(found) = els
            .iter()
            .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        else {
            panic!("expected rendered element with key '{key}'");
        };
        found
    }

    fn assert_tab_bar_highlight(
        els: &[rune::ElementInfo],
        bar_key: &str,
        tab_count: usize,
        expected_active_idx: usize,
        theme: &BroomieTheme,
    ) {
        let strip = find_element(els, &format!("{bar_key}-strip"));
        let active_key = format!("{bar_key}-tab-{expected_active_idx}");
        let active = find_element(els, &active_key);
        let active_label = find_element(els, &format!("{active_key}-label"));
        let active_dot = find_element(els, &format!("{active_key}-dot"));

        assert_eq!(active.role, "tab");
        assert!(
            active.fill.a >= 0.99,
            "[{bar_key}] active tab should have opaque highlight fill, got {:?}",
            active.fill
        );
        assert_ne!(
            active.fill, strip.fill,
            "[{bar_key}] active tab fill must differ from strip background ({:?})",
            strip.fill
        );
        assert_eq!(
            active_dot.fill, theme.kit.c.bg_accent,
            "[{bar_key}] active indicator dot should use theme accent color"
        );

        let Some(active_ink) = active_label.text_color else {
            panic!("[{bar_key}] active tab label missing text_color");
        };
        let active_contrast = contrast_ratio(active.fill, active_ink);
        assert!(
            active_contrast >= 4.5,
            "[{bar_key}] active tab text contrast must be >= 4.5:1, got {active_contrast:.2}"
        );
        let Some(ref active_style) = active_label.text_style else {
            panic!("[{bar_key}] active tab label missing text_style");
        };
        assert!(
            active_style.weight >= 550.0,
            "[{bar_key}] active tab label should be semibold, got {}",
            active_style.weight
        );

        for idx in 0..tab_count {
            if idx == expected_active_idx {
                continue;
            }
            let inact_key = format!("{bar_key}-tab-{idx}");
            let inactive = find_element(els, &inact_key);
            let inact_label = find_element(els, &format!("{inact_key}-label"));
            assert_eq!(inactive.role, "tab");
            assert_ne!(
                inactive.fill, active.fill,
                "[{bar_key}] inactive tab {idx} fill must differ from active tab fill"
            );
            assert!(
                els.iter()
                    .all(|el| el.exiting || el.key.as_deref() != Some(&format!("{inact_key}-dot"))),
                "[{bar_key}] inactive tab {idx} must not render active dot"
            );
            assert!(
                inactive.fill.a <= 0.001,
                "[{bar_key}] inactive tab {idx} should keep transparent resting fill, got {:?}",
                inactive.fill
            );
            assert_eq!(
                inact_label.text_color,
                Some(theme.kit.c.text_muted),
                "[{bar_key}] inactive tab {idx} should use muted text ink"
            );
        }
    }

    fn click_key<S: 'static>(rt: &mut Runtime<S>, key: &str) {
        let Some((x, y)) = rt.find(key) else {
            panic!("expected clickable element with key '{key}'");
        };
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        rt.pointer_move(0.0, 0.0);
        rt.settle_all();
        rt.frame(0.0);
    }

    #[test]
    fn hub_tabs_bar_highlights_active_tab_across_all_themes() {
        let themes = [
            (ThemeKind::Adaptive, false),
            (ThemeKind::Adaptive, true),
            (ThemeKind::Catppuccin, true),
            (ThemeKind::TokyoNight, true),
            (ThemeKind::Gruvbox, true),
            (ThemeKind::Dracula, true),
            (ThemeKind::Nord, true),
            (ThemeKind::HighContrast, true),
        ];

        for (kind, system_dark) in themes {
            let theme = BroomieTheme::resolve(kind, system_dark);
            assert_ne!(
                theme.kit.c.bg_button_neutral, theme.kit.c.layer_01,
                "{kind:?} (dark={system_dark}) neutral button fill must not equal layer_01"
            );

            fn render_theme_tab_bar(
                state: &(usize, BroomieTheme),
                _: &mut rune::Cx<(usize, BroomieTheme)>,
            ) -> rune::El {
                let (active_idx, theme_render) = state;
                let tabs = [
                    (
                        "First",
                        *active_idx == 0,
                        GuiAction::Navigate(GuiSection::Dashboard),
                    ),
                    (
                        "Second",
                        *active_idx == 1,
                        GuiAction::Navigate(GuiSection::Cleaner),
                    ),
                    (
                        "Third",
                        *active_idx == 2,
                        GuiAction::Navigate(GuiSection::Settings),
                    ),
                ];
                hub_tabs_bar(
                    theme_render,
                    "test-tabs",
                    &tabs,
                    None,
                    |s: &mut (usize, BroomieTheme), _tx, act| {
                        if let GuiAction::Navigate(sec) = act {
                            s.0 = match sec {
                                GuiSection::Dashboard => 0,
                                GuiSection::Cleaner => 1,
                                _ => 2,
                            };
                        }
                    },
                )
            }

            let mut rt = Runtime::new(
                (1usize, theme.clone()),
                render_theme_tab_bar,
                (640.0, 120.0),
                Env::new(system_dark, 1.0),
            );
            rt.frame(0.0);
            rt.frame(0.05);

            assert_tab_bar_highlight(&rt.elements(), "test-tabs", 3, 1, &theme);

            click_key(&mut rt, "test-tabs-tab-2");
            assert_eq!(rt.state.0, 2);
            assert_tab_bar_highlight(&rt.elements(), "test-tabs", 3, 2, &theme);

            // Hovering an inactive tab must not mask the active tab highlight.
            if let Some((hx, hy)) = rt.find("test-tabs-tab-0") {
                rt.pointer_move(hx, hy);
                rt.settle_all();
                rt.frame(0.0);
                let els = rt.elements();
                let hovered_inactive = find_element(&els, "test-tabs-tab-0");
                let active = find_element(&els, "test-tabs-tab-2");
                assert_ne!(
                    hovered_inactive.fill, active.fill,
                    "{kind:?} hovered inactive tab must stay distinct from active tab"
                );
                assert!(
                    els.iter()
                        .any(|el| !el.exiting && el.key.as_deref() == Some("test-tabs-tab-2-dot")),
                    "{kind:?} active dot must remain on active tab while another tab is hovered"
                );
            }
        }
    }

    #[test]
    fn clicking_tabs_updates_active_highlight_across_sections() {
        // 1. Settings tabs in both Dark and Light modes
        for system_dark in [true, false] {
            let state = build_standalone_preview_state("settings");
            let theme = BroomieTheme::resolve(state.config.theme, system_dark);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(system_dark, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert_tab_bar_highlight(
                &rt.elements(),
                "settings-tabs",
                SettingsTab::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "settings-tabs-tab-1");
            assert_eq!(rt.state.settings_tab, SettingsTab::CleaningVault);
            assert_tab_bar_highlight(
                &rt.elements(),
                "settings-tabs",
                SettingsTab::ALL.len(),
                1,
                &theme,
            );
            click_key(&mut rt, "settings-tabs-tab-3");
            assert_eq!(rt.state.settings_tab, SettingsTab::DaemonStartup);
            assert_tab_bar_highlight(
                &rt.elements(),
                "settings-tabs",
                SettingsTab::ALL.len(),
                3,
                &theme,
            );
        }

        // 2. Cleaner hub + category + risk tabs
        {
            let state = build_standalone_preview_state("cleaner");
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert_tab_bar_highlight(&rt.elements(), "hub-section-tabs", 2, 0, &theme);
            assert_tab_bar_highlight(
                &rt.elements(),
                "cleaner-cat-tabs",
                CleanerCategoryFilter::ALL.len(),
                0,
                &theme,
            );
            assert_tab_bar_highlight(
                &rt.elements(),
                "cleaner-risk-tabs",
                RiskFilter::ALL.len(),
                0,
                &theme,
            );

            click_key(&mut rt, "cleaner-cat-tabs-tab-2");
            assert_eq!(
                rt.state.cleaner_category_filter,
                CleanerCategoryFilter::ALL[2]
            );
            assert_tab_bar_highlight(
                &rt.elements(),
                "cleaner-cat-tabs",
                CleanerCategoryFilter::ALL.len(),
                2,
                &theme,
            );

            click_key(&mut rt, "cleaner-risk-tabs-tab-1");
            assert_eq!(rt.state.cleaner_risk_filter, RiskFilter::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "cleaner-risk-tabs",
                RiskFilter::ALL.len(),
                1,
                &theme,
            );

            click_key(&mut rt, "hub-section-tabs-tab-1");
            assert_eq!(rt.state.section, GuiSection::DevCaches);
            assert_tab_bar_highlight(&rt.elements(), "hub-section-tabs", 2, 1, &theme);
            assert_tab_bar_highlight(
                &rt.elements(),
                "dev-caches-subview-tabs",
                DevCachesSubView::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "dev-caches-subview-tabs-tab-1");
            assert_eq!(rt.state.dev_caches_subview, DevCachesSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "dev-caches-subview-tabs",
                DevCachesSubView::ALL.len(),
                1,
                &theme,
            );
        }

        // 3. Monitor & Agents + Junk Radar tabs
        {
            let state = build_standalone_preview_state("monitor");
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert_tab_bar_highlight(&rt.elements(), "hub-section-tabs", 3, 0, &theme);
            assert_tab_bar_highlight(
                &rt.elements(),
                "monitor-subview-tabs",
                MonitorSubView::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "monitor-subview-tabs-tab-2");
            assert_eq!(rt.state.monitor_subview, MonitorSubView::ALL[2]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "monitor-subview-tabs",
                MonitorSubView::ALL.len(),
                2,
                &theme,
            );

            click_key(&mut rt, "hub-section-tabs-tab-2");
            assert_eq!(rt.state.section, GuiSection::JunkRadar);
            assert_tab_bar_highlight(&rt.elements(), "hub-section-tabs", 3, 2, &theme);
            click_key(&mut rt, "radar-subview-tabs-tab-1");
            assert_eq!(rt.state.radar_subview, RadarSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "radar-subview-tabs",
                RadarSubView::ALL.len(),
                1,
                &theme,
            );
        }

        // 4. Apps & Security + Optimize tabs
        {
            let state = build_standalone_preview_state("apps");
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert_tab_bar_highlight(
                &rt.elements(),
                "apps-subview-tabs",
                AppsSubView::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "apps-subview-tabs-tab-3");
            assert_eq!(rt.state.apps_subview, AppsSubView::ALL[3]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "apps-subview-tabs",
                AppsSubView::ALL.len(),
                3,
                &theme,
            );

            click_key(&mut rt, "hub-section-tabs-tab-1");
            assert_eq!(rt.state.section, GuiSection::Optimize);
            assert_tab_bar_highlight(&rt.elements(), "hub-section-tabs", 2, 1, &theme);
            click_key(&mut rt, "opt-subview-tabs-tab-1");
            assert_eq!(rt.state.optimize_subview, OptimizeSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "opt-subview-tabs",
                OptimizeSubView::ALL.len(),
                1,
                &theme,
            );
        }

        // 5. Storage & Recovery tabs
        {
            let state = build_standalone_preview_state("disk");
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            click_key(&mut rt, "disk-subview-tabs-tab-1");
            assert_eq!(rt.state.disk_subview, DiskSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "disk-subview-tabs",
                DiskSubView::ALL.len(),
                1,
                &theme,
            );

            click_key(&mut rt, "hub-section-tabs-tab-1");
            assert_eq!(rt.state.section, GuiSection::Recovery);
            assert_tab_bar_highlight(&rt.elements(), "hub-section-tabs", 2, 1, &theme);
            click_key(&mut rt, "recovery-subtab-tabs-tab-1");
            assert_eq!(rt.state.recovery.sub_tab, RecoverySubTab::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "recovery-subtab-tabs",
                RecoverySubTab::ALL.len(),
                1,
                &theme,
            );
        }
    }
}
