//! Cleanup Schedules view: Auto-Hygiene profiles, OS timer controls, and quick link to
//! Smart Care scheduled deferral policy in Settings.

use broomie_i18n::tr;
use rune::{Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Switch};

use crate::components::inspector::bento_card;
use crate::state::{GuiAction, GuiSection, GuiState, SettingsTab};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the dedicated top-level Cleanup Schedules view.
pub fn render<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> rune::El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let sched = &state.settings_draft.smart_care_schedule;

    let smart_care_row = row()
        .key("schedules-smart-care-row")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .center_y()
        .flex_wrap()
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(tr(lang, "settings.scheduled_smart_care"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "smart_care.context_deferred"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "nav.section.settings"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Settings));
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSettingsTab(SettingsTab::SmartCareRules),
                    );
                })
                .build(k)
                .key("schedules-open-settings-btn"),
        )
        .child(
            Switch::new(sched.enabled)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSmartCareScheduleEnabled);
                })
                .build(k)
                .label(tr(lang, "settings.scheduled_smart_care"))
                .key("schedules-smart-care-enabled"),
        );

    let smart_care_card = bento_card(
        theme,
        "schedules-smart-care-card",
        tr(lang, "dash.smart_care_label"),
        None,
        Some(k.c.info.fg),
        None,
        vec![],
        smart_care_row,
    );

    col()
        .key("view-schedules")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(super::optimize::render_hygiene(state, theme, dispatch))
        .child(smart_care_card)
}
