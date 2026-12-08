//! Unified Broomie Filter Bar & Control Strip primitives (`FilterToolbar`, `filter_segment_track`,
//! `filter_trigger_button`, `filter_popover_trigger`, `filter_popover_section`,
//! `filter_popover_chip_grid`, `filter_dropdown_menu`, `sort_menu_control`, `tools_overflow_menu`,
//! `active_filter_chips_bar`, `list_selection_header`).
//!
//! Design invariants:
//! - Uniform `28.0px` control height across search inputs, segmented tracks, and menu triggers.
//! - Flat recessed surface (`layer_01`/`layer_02` + hairline `border_muted`, NO card drop shadow).
//! - `.role("region")` / `.role("group")` (NEVER `.role("toolbar")`, preserving `toolbar_count == 1`).
//! - Glass blur / gradients strictly gated on `theme.allows_glass()` for WCAG AAA HighContrast.

use broomie_core::Language;
use broomie_i18n::{tr, tr_fmt};
use rune::{Color, El, Icon, TextEdit, TextStyle, Tx, col, el, icon, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Menu, MenuEntry, MenuItem, Placement, Popover,
    TextInput, glyphs,
};

use crate::state::{GuiAction, GuiState};
use crate::theme::BroomieTheme;

/// Canonical height of every Tier 1 control in `FilterToolbar` (matches `TextInput` & `SegmentedControl`).
pub const FILTER_CONTROL_HEIGHT: f32 = 28.0;

/// Compact 16px stroke icon for filter popover triggers.
pub static ICON_SLIDERS: Icon = Icon {
    name: "broomie-sliders",
    view: 16.0,
    body: r#"<path d="M2.5 4.5h11M4.5 8h7M6.5 11.5h3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

/// Compact 16px stroke icon for sort menu triggers.
pub static ICON_SORT_ARROWS: Icon = Icon {
    name: "broomie-sort-arrows",
    view: 16.0,
    body: r#"<path d="M5.5 3.5v9M5.5 12.5l-2.5-2.5M5.5 12.5l2.5-2.5M10.5 12.5v-9M10.5 3.5L8 6M10.5 3.5L13 6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Compact 16px descending arrow icon.
pub static ICON_ARROW_DOWN: Icon = Icon {
    name: "broomie-arrow-down",
    view: 16.0,
    body: r#"<path d="M8 3.5v9M8 12.5l-3.25-3.25M8 12.5l3.25-3.25" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Compact 16px ascending arrow icon.
pub static ICON_ARROW_UP: Icon = Icon {
    name: "broomie-arrow-up",
    view: 16.0,
    body: r#"<path d="M8 12.5v-9M8 3.5L4.75 6.75M8 3.5l3.25 3.25" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Compact 16px horizontal ellipsis icon for secondary tools overflow triggers.
pub static ICON_MORE_HORIZONTAL: Icon = Icon {
    name: "broomie-more-horizontal",
    view: 16.0,
    body: r#"<circle cx="3.5" cy="8" r="1.25" fill="currentColor"/><circle cx="8" cy="8" r="1.25" fill="currentColor"/><circle cx="12.5" cy="8" r="1.25" fill="currentColor"/>"#,
};

/// Outer flat container for Tier 1 filter controls + optional Tier 2 active-filter chips row.
/// Uses `.role("region")` (never `"toolbar"`) so global `toolbar_count == 1` holds.
pub struct FilterToolbar {
    key: String,
    a11y_label: String,
    leading: Vec<El>,
    trailing: Vec<El>,
    active_chips: Option<El>,
}

impl FilterToolbar {
    /// Creates a new `FilterToolbar` with a stable container key and accessible region label.
    pub fn new(key: impl Into<String>, a11y_label: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            a11y_label: a11y_label.into(),
            leading: Vec::new(),
            trailing: Vec::new(),
            active_chips: None,
        }
    }

    /// Appends a leading control (e.g., search input, primary scope segment, or filter trigger).
    pub fn leading(mut self, el: El) -> Self {
        self.leading.push(el);
        self
    }

    /// Appends multiple leading controls.
    pub fn leading_many(mut self, els: impl IntoIterator<Item = El>) -> Self {
        self.leading.extend(els);
        self
    }

    /// Appends a trailing control (e.g., sort control, tools overflow, or item count).
    pub fn trailing(mut self, el: El) -> Self {
        self.trailing.push(el);
        self
    }

    /// Appends multiple trailing controls.
    pub fn trailing_many(mut self, els: impl IntoIterator<Item = El>) -> Self {
        self.trailing.extend(els);
        self
    }

    /// Optional Tier 2 strip (pass `Some(...)` ONLY when >= 1 non-default filter is active).
    pub fn active_chips(mut self, chips_row: Option<El>) -> Self {
        self.active_chips = chips_row;
        self
    }

    /// Builds the flat recessed toolbar region and optional Tier 2 active filter chips row.
    pub fn build(self, theme: &BroomieTheme) -> El {
        let k = &theme.kit;
        let bar_fill = if theme.is_high_contrast() {
            k.c.bg_deep
        } else if theme.dark {
            k.c.layer_01.alpha(0.72)
        } else {
            k.c.layer_02
        };
        let bar_border = if theme.is_high_contrast() {
            k.c.border_strong
        } else {
            k.c.border_muted
        };

        let mut primary = row()
            .key(format!("{}-primary", self.key))
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(6.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.md)
            .continuous_corners()
            .fill(bar_fill)
            .border(1.0, bar_border);

        if !self.leading.is_empty() {
            primary = primary.child(
                row()
                    .shrink()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .children(self.leading),
            );
        }

        primary = primary.child(spacer());

        if !self.trailing.is_empty() {
            primary = primary.child(
                row()
                    .shrink()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .children(self.trailing),
            );
        }

        let mut wrapper = col()
            .key(self.key)
            .role("region")
            .label(self.a11y_label)
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(primary);

        if let Some(chips) = self.active_chips {
            wrapper = wrapper.child(chips);
        }
        wrapper
    }
}

/// Option inside [`filter_segment_track`] or [`filter_popover_chip_grid`].
pub struct FilterSegmentOption {
    pub key: String,
    pub label: String,
    pub count: Option<usize>,
    pub dot_color: Option<Color>,
    pub active: bool,
    pub action: GuiAction,
}

/// Quiet `28px`-tall segmented filter track (standardized from `views/logs.rs`).
/// Inactive items are borderless ghost pills; ONLY the active item gets a lifted surface pill.
pub fn filter_segment_track<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    a11y_label: &str,
    options: Vec<FilterSegmentOption>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let track_fill = if theme.is_high_contrast() {
        k.c.bg_deep
    } else if theme.dark {
        k.c.bg_deep.alpha(0.75)
    } else {
        k.c.layer_03
    };
    let track_border = if theme.is_high_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };
    let active_fill = if theme.is_high_contrast() {
        k.c.bg_accent
    } else if theme.dark {
        k.c.layer_02
    } else {
        k.c.layer_01
    };
    let active_border = if theme.is_high_contrast() {
        k.c.border_strong
    } else {
        k.c.border_base
    };
    let active_fg = if theme.is_high_contrast() {
        k.c.text_inverse
    } else {
        k.c.text_base
    };

    let count_font = TextStyle {
        size: 10.5,
        weight: 600.0,
        line_height: 14.0,
        features: "'tnum' 1",
        ..k.ty.small_medium
    };

    let mut track = row()
        .key(key.to_string())
        .role("radiogroup")
        .label(a11y_label.to_string())
        .shrink()
        .min_w(0.0)
        .min_h(FILTER_CONTROL_HEIGHT)
        .padding(3.0)
        .gap(2.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(track_fill)
        .border(1.0, track_border);

    for opt in options {
        let act = opt.action;
        let active = opt.active;
        let mut pill = row()
            .key(opt.key.clone())
            .role("radio")
            .label(opt.label.clone())
            .checked(active)
            .focusable(true)
            .h(22.0)
            .px(8.0)
            .gap(5.0)
            .center_y()
            .radius(k.radius.sm)
            .continuous_corners()
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, act.clone());
            });

        if active {
            pill = pill
                .fill(active_fill)
                .border(1.0, active_border)
                .hover_fill(k.on(k.c.hover, active_fill));
        } else {
            pill = pill.hover_fill(k.c.hover);
        }

        if let Some(dot) = opt.dot_color {
            pill = pill.child(el().size(6.0, 6.0).radius(3.0).fill(dot).a11y_hidden());
        }

        pill = pill.child(
            text(opt.label)
                .key(format!("{}-label", opt.key))
                .font(if active {
                    k.ty.small_medium
                } else {
                    k.ty.small
                })
                .color(if active { active_fg } else { k.c.text_muted })
                .a11y_hidden(),
        );

        if let Some(n) = opt.count {
            pill = pill.child(
                text(n.to_string())
                    .font(count_font)
                    .color(if active {
                        active_fg.alpha(0.75)
                    } else {
                        k.c.text_faint
                    })
                    .a11y_hidden(),
            );
        }

        track = track.child(pill);
    }

    track
}

/// Shared `28px` search input wrapper for `FilterToolbar` using native `clear_button()`.
pub fn filter_search_input<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    placeholder: &str,
    input_state: &TextEdit,
    on_edit: fn(&mut S) -> &mut TextEdit,
    on_change: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let k = &theme.kit;
    el().w(200.0).shrink().min_w(140.0).max_w(260.0).child(
        TextInput::new(input_state)
            .placeholder(placeholder)
            .label(placeholder)
            .leading_icon(&glyphs::SEARCH)
            .clear_button()
            .width(None)
            .on_edit(on_edit)
            .on_change(on_change)
            .build(k)
            .key(key.to_string()),
    )
}

/// Shared `28px` menu/popover trigger button used by `Filter ▾`, `Sort: X ▾`, and `Tools •••`.
#[allow(clippy::too_many_arguments)]
pub fn filter_trigger_button<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    a11y_label: &str,
    leading_icon: Option<&'static Icon>,
    label: Option<&str>,
    active_count: usize,
    show_chevron: bool,
    open: bool,
    on_press: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let highlighted = active_count > 0 || open;
    let (bg, border, fg) = if theme.is_high_contrast() {
        if highlighted {
            (k.c.bg_accent, k.c.border_strong, k.c.text_inverse)
        } else {
            (k.c.bg_deep, k.c.border_strong, k.c.text_base)
        }
    } else if highlighted {
        (
            k.c.bg_accent.alpha(if theme.dark { 0.16 } else { 0.11 }),
            k.c.bg_accent.alpha(0.45),
            k.c.text_base,
        )
    } else {
        (
            if theme.dark {
                k.c.layer_02
            } else {
                k.c.layer_01
            },
            k.c.border_weak,
            k.c.text_base,
        )
    };

    let mut btn = row()
        .key(key.to_string())
        .role("button")
        .label(a11y_label.to_string())
        .expanded(open)
        .focusable(true)
        .h(FILTER_CONTROL_HEIGHT)
        .px(if label.is_some() { 9.0 } else { 7.0 })
        .gap(5.0)
        .center_y()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(bg)
        .border(1.0, border)
        .hover_fill(k.on(k.c.hover, bg))
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, on_press.clone());
        });

    if let Some(ic) = leading_icon {
        let icon_fg = if theme.is_high_contrast() && highlighted {
            k.c.text_inverse
        } else if highlighted {
            k.c.bg_accent
        } else {
            k.c.icon_muted
        };
        btn = btn.child(icon(ic, 13.0).color(icon_fg).a11y_hidden());
    }

    if let Some(lbl) = label {
        btn = btn.child(text(lbl).font(k.ty.small_medium).color(fg).a11y_hidden());
    }

    if active_count > 0 {
        let badge_font = TextStyle {
            size: 10.5,
            weight: 600.0,
            line_height: 14.0,
            features: "'tnum' 1",
            ..k.ty.small_medium
        };
        let badge_fill = if theme.is_high_contrast() {
            k.c.text_inverse
        } else {
            k.c.bg_accent
        };
        let badge_fg = if theme.is_high_contrast() {
            k.c.bg_deep
        } else {
            k.c.text_inverse
        };
        btn = btn.child(
            row()
                .h(16.0)
                .min_w(16.0)
                .px(4.5)
                .center()
                .radius(8.0)
                .fill(badge_fill)
                .child(
                    text(active_count.to_string())
                        .font(badge_font)
                        .color(badge_fg)
                        .a11y_hidden(),
                ),
        );
    }

    if show_chevron {
        let chev_fg = if theme.is_high_contrast() && highlighted {
            k.c.text_inverse
        } else {
            k.c.icon_muted
        };
        btn = btn.child(
            icon(
                if open {
                    &glyphs::CHEVRON_UP
                } else {
                    &glyphs::CHEVRON_DOWN
                },
                11.0,
            )
            .color(chev_fg)
            .a11y_hidden(),
        );
    }

    btn
}

/// Anchored `Filter ▾` multi-facet Popover built on `rune_kit::Popover`.
#[allow(clippy::too_many_arguments)]
pub fn filter_popover_trigger<S: 'static>(
    theme: &BroomieTheme,
    menu_id: &str,
    trigger_key: &str,
    label: &str,
    title: &str,
    active_count: usize,
    open: bool,
    content: El,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let trigger = filter_trigger_button(
        theme,
        trigger_key,
        label,
        Some(&ICON_SLIDERS),
        Some(label),
        active_count,
        true,
        open,
        GuiAction::ToggleFilterMenu(menu_id.to_string()),
        dispatch,
    );

    let mut pop = Popover::new(format!("{menu_id}-overlay"))
        .trigger(trigger)
        .title(title)
        .open(open)
        .placement(Placement::BottomStart)
        .gutter(6.0)
        .padding(12.0)
        .modal_wheel_outside(true)
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CloseFilterMenu);
        })
        .child(col().w(296.0).max_w(296.0).gap(12.0).child(content));

    if theme.allows_glass() {
        pop = pop.backdrop_blur(18.0).surface_fill(theme.surface_glass);
    } else {
        pop = pop.backdrop_blur(0.0).surface_fill(k.c.bg_deep);
    }

    pop.build(k, layer)
}

/// Section wrapper inside a `Filter ▾` popover (muted section header + compact control group).
pub fn filter_popover_section(theme: &BroomieTheme, title: &str, body: El) -> El {
    let k = &theme.kit;
    col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(
            text(title.to_uppercase())
                .font(TextStyle {
                    size: 10.5,
                    weight: 600.0,
                    line_height: 14.0,
                    tracking: 0.4,
                    ..k.ty.small_medium
                })
                .color(k.c.text_muted),
        )
        .child(body)
}

/// Compact chip grid inside a `Filter ▾` popover (replaces inline Mini outline soup).
pub fn filter_popover_chip_grid<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    options: Vec<FilterSegmentOption>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut grid = row()
        .key(key.to_string())
        .role("radiogroup")
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap();

    for opt in options {
        let act = opt.action;
        let active = opt.active;
        let (fill, border, fg) = if theme.is_high_contrast() {
            if active {
                (k.c.bg_accent, k.c.border_strong, k.c.text_inverse)
            } else {
                (k.c.bg_deep, k.c.border_strong, k.c.text_base)
            }
        } else if active {
            (
                k.c.bg_accent.alpha(if theme.dark { 0.18 } else { 0.12 }),
                k.c.bg_accent.alpha(0.55),
                k.c.text_base,
            )
        } else {
            (k.c.layer_02, k.c.border_muted, k.c.text_muted)
        };

        let mut pill = row()
            .key(opt.key.clone())
            .role("radio")
            .label(opt.label.clone())
            .checked(active)
            .focusable(true)
            .h(24.0)
            .px(8.0)
            .gap(5.0)
            .center_y()
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(fill)
            .border(1.0, border)
            .hover_fill(k.on(k.c.hover, fill))
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, act.clone());
            });

        if let Some(dot) = opt.dot_color {
            pill = pill.child(el().size(6.0, 6.0).radius(3.0).fill(dot).a11y_hidden());
        }

        pill = pill.child(
            text(opt.label)
                .key(format!("{}-label", opt.key))
                .font(if active {
                    k.ty.small_medium
                } else {
                    k.ty.small
                })
                .color(fg)
                .a11y_hidden(),
        );

        if let Some(n) = opt.count {
            pill = pill.child(
                text(n.to_string())
                    .font(TextStyle {
                        size: 10.5,
                        weight: 600.0,
                        line_height: 14.0,
                        features: "'tnum' 1",
                        ..k.ty.small_medium
                    })
                    .color(if active {
                        fg.alpha(0.8)
                    } else {
                        k.c.text_faint
                    })
                    .a11y_hidden(),
            );
        }

        grid = grid.child(pill);
    }

    grid
}

/// Footer row inside a `Filter ▾` popover (`Reset all` on left, `Done` on right).
pub fn filter_popover_footer<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    has_active: bool,
    reset_action: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    row()
        .w_full()
        .min_w(0.0)
        .pt(4.0)
        .center_y()
        .child(
            Button::new(tr(lang, "gui.filter.reset_all"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(!has_active)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, reset_action.clone());
                })
                .build(k),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "gui.filter.done"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                })
                .build(k),
        )
}

/// Entry inside [`filter_dropdown_menu`].
pub struct FilterMenuOption {
    pub key: String,
    pub label: String,
    pub badge: Option<String>,
    pub active: bool,
    pub action: GuiAction,
}

/// Anchored single-facet dropdown `Menu` (`[Ecosystem: All ▾]`, `[Provider: All ▾]`, etc.).
#[allow(clippy::too_many_arguments)]
pub fn filter_dropdown_menu<S: 'static>(
    theme: &BroomieTheme,
    menu_id: &str,
    trigger_key: &str,
    label: &str,
    a11y_label: &str,
    leading_icon: Option<&'static Icon>,
    highlighted_count: usize,
    options: Vec<FilterMenuOption>,
    open: bool,
    placement: Placement,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let trigger = filter_trigger_button(
        theme,
        trigger_key,
        a11y_label,
        leading_icon,
        Some(label),
        highlighted_count,
        true,
        open,
        GuiAction::ToggleFilterMenu(menu_id.to_string()),
        dispatch,
    );

    let mut menu = Menu::new(format!("{menu_id}-overlay"))
        .trigger(trigger)
        .label(a11y_label)
        .open(open)
        .placement(placement)
        .gutter(4.0)
        .modal_wheel_outside(true)
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CloseFilterMenu);
        });

    if theme.allows_glass() {
        menu = menu.backdrop_blur(18.0).surface_fill(theme.surface_glass);
    } else {
        menu = menu.backdrop_blur(0.0).surface_fill(k.c.bg_deep);
    }

    for opt in options {
        let act = opt.action;
        let mut item = MenuItem::new(opt.label)
            .key(opt.key)
            .checked(opt.active)
            .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseFilterMenu);
                dispatch(s, tx, act.clone());
            });
        if let Some(badge) = opt.badge {
            item = item.badge(badge);
        }
        menu = menu.item(item);
    }

    menu.build(k, layer)
}

/// Sort choice entry inside [`sort_menu_control`].
pub struct SortMenuOption {
    pub key: String,
    pub label: String,
    pub active: bool,
    pub action: GuiAction,
}

/// Renders a paired `[⇅ <Active Field> ▾]` Menu + `[↓/↑]` 1-click direction toggle (`28px` tall).
/// Preserves semantic `{prefix}-sort-bar`, `{prefix}-sort-{field}`, and `{prefix}-sort-dir-btn` keys.
#[allow(clippy::too_many_arguments)]
pub fn sort_menu_control<S: 'static>(
    theme: &BroomieTheme,
    menu_id: &str,
    bar_key: &str,
    dir_btn_key: &str,
    active_label: &str,
    sort_desc: bool,
    dir_a11y_label: &str,
    options: Vec<SortMenuOption>,
    open: bool,
    toggle_dir_action: GuiAction,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let trigger = filter_trigger_button(
        theme,
        &format!("{bar_key}-trigger"),
        active_label,
        Some(&ICON_SORT_ARROWS),
        Some(active_label),
        0,
        true,
        open,
        GuiAction::ToggleFilterMenu(menu_id.to_string()),
        dispatch,
    );

    let mut menu = Menu::new(format!("{menu_id}-overlay"))
        .trigger(trigger)
        .label(active_label)
        .open(open)
        .placement(Placement::BottomEnd)
        .gutter(4.0)
        .modal_wheel_outside(true)
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CloseFilterMenu);
        });

    if theme.allows_glass() {
        menu = menu.backdrop_blur(18.0).surface_fill(theme.surface_glass);
    } else {
        menu = menu.backdrop_blur(0.0).surface_fill(k.c.bg_deep);
    }

    for opt in options {
        let act = opt.action;
        menu = menu.item(
            MenuItem::new(opt.label)
                .key(opt.key)
                .checked(opt.active)
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(s, tx, act.clone());
                }),
        );
    }

    let dir_btn = filter_trigger_button(
        theme,
        dir_btn_key,
        dir_a11y_label,
        Some(if sort_desc {
            &ICON_ARROW_DOWN
        } else {
            &ICON_ARROW_UP
        }),
        None,
        0,
        false,
        false,
        toggle_dir_action,
        dispatch,
    );

    row()
        .key(bar_key.to_string())
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .child(menu.build(k, layer))
        .child(dir_btn)
}

/// Anchored `[•••]` overflow `Menu` for secondary tools (Plan, Export, Empty Trash, Power scripts).
#[allow(clippy::too_many_arguments)]
pub fn tools_overflow_menu<S: 'static>(
    theme: &BroomieTheme,
    menu_id: &str,
    trigger_key: &str,
    a11y_label: &str,
    entries: Vec<MenuEntry>,
    open: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let trigger = filter_trigger_button(
        theme,
        trigger_key,
        a11y_label,
        Some(&ICON_MORE_HORIZONTAL),
        None,
        0,
        false,
        open,
        GuiAction::ToggleFilterMenu(menu_id.to_string()),
        dispatch,
    );

    let mut menu = Menu::new(format!("{menu_id}-overlay"))
        .trigger(trigger)
        .label(a11y_label)
        .open(open)
        .placement(Placement::BottomEnd)
        .gutter(4.0)
        .modal_wheel_outside(true)
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CloseFilterMenu);
        });

    if theme.allows_glass() {
        menu = menu.backdrop_blur(18.0).surface_fill(theme.surface_glass);
    } else {
        menu = menu.backdrop_blur(0.0).surface_fill(k.c.bg_deep);
    }

    for entry in entries {
        menu = match entry {
            MenuEntry::Item(item) => menu.item(*item),
            MenuEntry::Separator => menu.separator(),
            MenuEntry::Label(label) => menu.group_label(label),
            MenuEntry::Custom(row) => menu.custom(row),
        };
    }

    menu.build(k, layer)
}

/// Removable active-filter chip for Tier 2 (`[Risk: Safe ×]`).
pub struct ActiveFilterChip {
    pub key: String,
    pub facet: String,
    pub value: String,
    pub dot_color: Option<Color>,
    pub remove_action: GuiAction,
}

/// Renders Tier 2 Active Filter Chips strip. Returns `None` when `chips` is empty (`0px` height!).
pub fn active_filter_chips_bar<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    chips: Vec<ActiveFilterChip>,
    reset_label: &str,
    reset_action: Option<GuiAction>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if chips.is_empty() {
        return None;
    }
    let k = &theme.kit;
    let chip_bg = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        k.c.bg_accent.alpha(if theme.dark { 0.12 } else { 0.08 })
    };
    let chip_border = if theme.is_high_contrast() {
        k.c.border_strong
    } else {
        k.c.bg_accent.alpha(0.32)
    };

    let mut bar = row()
        .key(key.to_string())
        .role("group")
        .w_full()
        .min_w(0.0)
        .px(2.0)
        .gap(6.0)
        .center_y()
        .flex_wrap();

    for chip in chips {
        let act = chip.remove_action;
        let a11y = format!("{}: {}", chip.facet, chip.value);
        let mut pill = row()
            .key(chip.key)
            .role("button")
            .label(a11y)
            .focusable(true)
            .h(24.0)
            .px(8.0)
            .gap(5.0)
            .center_y()
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(chip_bg)
            .border(1.0, chip_border)
            .hover_fill(k.on(k.c.hover, chip_bg))
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, act.clone());
            });

        if let Some(dot) = chip.dot_color {
            pill = pill.child(el().size(6.0, 6.0).radius(3.0).fill(dot).a11y_hidden());
        }

        pill = pill
            .child(
                text(format!("{}:", chip.facet))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .a11y_hidden(),
            )
            .child(
                text(chip.value)
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .a11y_hidden(),
            )
            .child(
                icon(&glyphs::CLOSE, 10.0)
                    .color(k.c.icon_muted)
                    .a11y_hidden(),
            );

        bar = bar.child(pill);
    }

    if let Some(reset_act) = reset_action {
        bar = bar.child(
            Button::new(reset_label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, reset_act.clone());
                })
                .build(k)
                .key(format!("{key}-reset")),
        );
    }

    Some(bar)
}

/// Quiet `32px` selection strip fused directly into the top of a list card (CleanMyMac / Linear style).
/// Replaces heavy outline button rows (`Select All`, `Select Safe`, `Clear`) inside filter cards.
#[allow(clippy::too_many_arguments)]
pub fn list_selection_header<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    all_selected: bool,
    select_all_label: &str,
    select_all_key: &str,
    on_toggle_all: GuiAction,
    quick_helpers: Vec<(String, String, GuiAction)>,
    summary_text: String,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let strip_bg = if theme.is_high_contrast() {
        k.c.bg_deep
    } else if theme.dark {
        k.c.layer_02.alpha(0.55)
    } else {
        k.c.layer_02
    };
    let summary_font = TextStyle {
        features: "'tnum' 1",
        ..k.ty.small_medium
    };

    let mut left = row()
        .shrink()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            Checkbox::new(all_selected)
                .label(select_all_label)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, on_toggle_all.clone());
                })
                .build(k)
                .key(select_all_key.to_string()),
        );

    for (h_key, h_label, h_act) in quick_helpers {
        left = left.child(
            Button::new(h_label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, h_act.clone());
                })
                .build(k)
                .key(h_key),
        );
    }

    row()
        .key(key.to_string())
        .role("group")
        .w_full()
        .min_w(0.0)
        .min_h(32.0)
        .px(12.0)
        .py(4.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .fill(strip_bg)
        .border_sides(
            [0.0, 0.0, 1.0, 0.0],
            if theme.is_high_contrast() {
                k.c.border_strong
            } else {
                k.c.border_muted
            },
        )
        .child(left)
        .child(spacer())
        .child(
            text(summary_text)
                .key(format!("{key}-summary"))
                .font(summary_font)
                .color(k.c.text_muted),
        )
}

/// Formats a right-aligned tabular item counter (`"40 items"` or `"14 / 40"`).
pub fn filter_count_label(theme: &BroomieTheme, lang: Language, shown: usize, total: usize) -> El {
    let k = &theme.kit;
    let label = if shown == total {
        tr_fmt(
            lang,
            "gui.filter.items_count",
            &[("count", &total.to_string())],
        )
    } else {
        tr_fmt(
            lang,
            "gui.filter.items_filtered",
            &[("shown", &shown.to_string()), ("total", &total.to_string())],
        )
    };
    text(label)
        .font(TextStyle {
            features: "'tnum' 1",
            ..k.ty.small
        })
        .color(k.c.text_muted)
}

/// Checks if a given single-slot filter menu key is currently open.
pub fn is_filter_menu_open(state: &GuiState, menu_id: &str) -> bool {
    state.active_filter_menu.as_deref() == Some(menu_id)
}
