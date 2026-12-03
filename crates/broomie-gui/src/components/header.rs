//! Adaptive native WindowTitlebar + section Toolbar header with search and Jobs trigger.

use broomie_core::Language;
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, row, text};
use rune_kit::shell::{Toolbar, WindowTitlebar};
use rune_kit::{Button, ButtonVariant, ControlSize, Spinner, TextInput, glyphs};

use crate::state::{GuiAction, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the optional adaptive [`WindowTitlebar`] (only when `cx.chrome_insets().height > 0.0`)
/// and the content section [`Toolbar`].
pub fn render_header<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    cx: &Cx<S>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let insets = cx.chrome_insets();

    let title_el = row().gap(8.0).center_y().child(
        text(tr(lang, state.section.i18n_key()))
            .key("section-title")
            .font(k.ty.body_medium)
            .color(k.c.text_base),
    );

    let search_input = TextInput::new(&state.widgets.search_edit)
        .placeholder(tr(lang, "gui.cleaner.search_placeholder"))
        .label("Search")
        .leading_icon(&glyphs::SEARCH)
        .clear_button()
        .width(Some(220.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetSearchQuery(q));
        })
        .build(k)
        .key("header-search-input");

    let active_jobs = state
        .background_jobs
        .iter()
        .filter(|j| j.state == broomie_core::BackgroundJobState::Running)
        .count();
    let jobs_label = if active_jobs > 0 {
        format!("{} ({active_jobs})", tr(lang, "nav.open_jobs_drawer"))
    } else {
        tr(lang, "nav.open_jobs_drawer").to_string()
    };
    let jobs_btn = Button::new(jobs_label)
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleJobsDrawer);
        })
        .build(k)
        .key("action-jobs-drawer");

    let refresh_or_cancel = if state.busy || state.active_slot_count > 0 {
        row()
            .gap(6.0)
            .center_y()
            .child(Spinner::new().size(14.0).build(k))
            .child(
                Button::new(tr(lang, "modal.btn_cancel"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CancelActiveSlot);
                    })
                    .build(k)
                    .key("action-cancel"),
            )
            .child(
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshActiveSection);
                    })
                    .build(k)
                    .key("action-refresh"),
            )
    } else {
        row().child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveSection);
                })
                .build(k)
                .key("action-refresh"),
        )
    };

    let toolbar = Toolbar::new()
        .leading(title_el)
        .trailing(
            row()
                .gap(8.0)
                .center_y()
                .child(search_input)
                .child(jobs_btn)
                .child(refresh_or_cancel),
        )
        .build(k);

    let mut header_col = col().key("app-header").w_full();
    if insets.height > 0.0 {
        let titlebar = WindowTitlebar::from_insets(insets)
            .fill(k.c.bg_deep)
            .leading(
                text("broomie")
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .build(k);
        header_col = header_col.child(titlebar);
    }
    header_col.child(toolbar)
}
