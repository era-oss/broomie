//! Reusable wrap-safe inline trust badges for Plain-English Explainer cards.
//!
//! Renders *"Why safe · Rebuild cost · Never touches · Provenance"* chips using
//! 7-language i18n (`EN / VI / JA / zh-CN / DE / FR / ES`) and strict narrow-pane
//! (`960×620`, `ui_font_scale = 1.15`) wrap-safety.

use broomie_core::{ExplainerProvenance, Language, PlainEnglishExplanation};
use broomie_i18n::tr;
use rune::{Color, El, col, row, text};

use crate::components::inspector::status_pill;
use crate::theme::BroomieTheme;

fn provenance_colors(theme: &BroomieTheme, prov: ExplainerProvenance) -> (Color, Color, Color) {
    let k = &theme.kit;
    match prov {
        ExplainerProvenance::OsStandard | ExplainerProvenance::VendorDocs => {
            (k.c.info.fg, k.c.info.bg, k.c.info.border)
        }
        ExplainerProvenance::BroomieRule | ExplainerProvenance::AppBlueprint => {
            (k.c.success.fg, k.c.success.bg, k.c.success.border)
        }
        ExplainerProvenance::CommunityDataset | ExplainerProvenance::LocalOverride => {
            (k.c.text_base, k.c.layer_02, k.c.border_base)
        }
        ExplainerProvenance::Heuristic | ExplainerProvenance::AiAssisted => {
            (k.c.warning.fg, k.c.warning.bg, k.c.warning.border)
        }
    }
}

fn trust_detail_chip(
    theme: &BroomieTheme,
    key: String,
    label: &str,
    value: &str,
    fg: Color,
    bg: Color,
    border: Color,
) -> El {
    let k = &theme.kit;
    row()
        .key(key)
        .role("status")
        .label(format!("{label}: {value}"))
        .w_full()
        .min_w(0.0)
        .px(8.0)
        .py(4.0)
        .gap(6.0)
        .items_start()
        .flex_wrap()
        .radius(k.radius.sm)
        .fill(bg)
        .border(1.0, border)
        .child(
            text(format!("{label}:"))
                .font(k.ty.small_medium)
                .color(fg)
                .shrink()
                .min_w(0.0)
                .a11y_hidden(),
        )
        .child(
            text(value)
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .a11y_hidden(),
        )
}

/// Renders inline trust chips (*"Why safe · Rebuild cost · Never touches · Provenance"*)
/// for a [`PlainEnglishExplanation`].
///
/// Safe in narrow panes (`960×620`, `ui_font_scale = 1.15`): every pill bar uses
/// `.flex_wrap().shrink().min_w(0.0)` and every detail string wraps cleanly inside bounded width.
pub fn explainer_trust_badges(
    theme: &BroomieTheme,
    lang: Language,
    key_prefix: &str,
    exp: &PlainEnglishExplanation,
) -> El {
    let k = &theme.kit;
    let safety_role = if exp.safe_to_disable_or_clean {
        k.c.success
    } else {
        k.c.warning
    };
    let safety_key = if exp.safe_to_disable_or_clean {
        "explainer.badge.safe_yes"
    } else {
        "explainer.badge.safe_no"
    };

    let mut pill_strip = row()
        .key(format!("{key_prefix}-trust-pills"))
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .child(
            status_pill(
                theme,
                tr(lang, safety_key),
                safety_role.fg,
                safety_role.bg,
                safety_role.border,
            )
            .key(format!("{key_prefix}-safety-pill")),
        );

    if let Some(prov) = exp.trust.provenance {
        let (fg, bg, border) = provenance_colors(theme, prov);
        let prov_label = format!(
            "{}: {}",
            tr(lang, "explainer.trust.provenance"),
            tr(lang, prov.label_key())
        );
        pill_strip = pill_strip.child(
            status_pill(theme, prov_label, fg, bg, border)
                .key(format!("{key_prefix}-provenance-pill")),
        );
    }

    let mut root = col()
        .key(format!("{key_prefix}-trust-badges"))
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(pill_strip);

    if let Some(why_safe) = exp
        .trust
        .why_safe
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let label_key = if exp.safe_to_disable_or_clean {
            "explainer.trust.why_safe"
        } else {
            "explainer.trust.why_not_safe"
        };
        let role = if exp.safe_to_disable_or_clean {
            k.c.success
        } else {
            k.c.warning
        };
        root = root.child(trust_detail_chip(
            theme,
            format!("{key_prefix}-why-safe"),
            tr(lang, label_key),
            why_safe,
            role.fg,
            role.bg,
            role.border,
        ));
    }

    if let Some(rebuild_cost) = exp
        .trust
        .rebuild_cost
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        root = root.child(trust_detail_chip(
            theme,
            format!("{key_prefix}-rebuild-cost"),
            tr(lang, "explainer.trust.rebuild_cost"),
            rebuild_cost,
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    if let Some(never_touches) = exp
        .trust
        .never_touches
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        root = root.child(trust_detail_chip(
            theme,
            format!("{key_prefix}-never-touches"),
            tr(lang, "explainer.trust.never_touches"),
            never_touches,
            k.c.text_base,
            k.c.layer_02,
            k.c.border_base,
        ));
    }

    root
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use broomie_core::{
        CoreBackend, ExplainerKind, ExplainerProvenance, ExplainerTrust, Language, MockCoreBackend,
        PlainEnglishExplanation,
    };
    use rune::{Env, Runtime};

    use crate::GuiAdapter;
    use crate::app::view_gui;
    use crate::preview::audit_runtime_layout;
    use crate::state::GuiSection;

    fn sample_explanation() -> PlainEnglishExplanation {
        PlainEnglishExplanation {
            kind: ExplainerKind::Cleaner,
            identifier: "dev.rust".to_string(),
            title: "Rust Cargo & Target Artifacts".to_string(),
            summary: "Removes aged compiled target artifacts and downloaded crate archives."
                .to_string(),
            category: "dev_cleaner".to_string(),
            safe_to_disable_or_clean: true,
            safety_notes: "Source files remain untouched.".to_string(),
            source: "embedded".to_string(),
            used_network: false,
            ai_note: None,
            trust: ExplainerTrust {
                why_safe: Some(
                    "Compiled intermediates are deterministically regenerated from Cargo.lock."
                        .to_string(),
                ),
                rebuild_cost: Some("Medium: next cargo build recompiles crates".to_string()),
                never_touches: Some(
                    "Rust source code, Cargo.toml, Cargo.lock, and credentials.".to_string(),
                ),
                provenance: Some(ExplainerProvenance::BroomieRule),
            },
        }
    }

    #[tokio::test]
    async fn explainer_trust_badges_render_all_four_trust_chips_across_7_languages_without_overflow()
     {
        let exp = sample_explanation();
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut base = adapter.initial_state();
        adapter
            .refresh_section(&mut base, GuiSection::Cleaner)
            .await
            .expect("refresh cleaner");
        base.section = GuiSection::Cleaner;
        base.last_explanation = Some(Box::new(exp));
        base.ui_font_scale = 1.15;
        base.widgets.inspector_pane.set_open(false);

        let langs = [
            Language::En,
            Language::Vi,
            Language::Ja,
            Language::ZhCn,
            Language::De,
            Language::Fr,
            Language::Es,
        ];
        for lang in langs {
            let mut st = base.clone();
            st.config.lang = lang;
            st.settings_draft.lang = lang;
            let mut rt = Runtime::new(st, view_gui, (960.0, 620.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert!(rt.find("cleaner-explainer-banner-trust-badges").is_some());
            assert!(rt.find("cleaner-explainer-banner-safety-pill").is_some());
            assert!(
                rt.find("cleaner-explainer-banner-provenance-pill")
                    .is_some()
            );
            assert!(rt.find("cleaner-explainer-banner-why-safe").is_some());
            assert!(rt.find("cleaner-explainer-banner-rebuild-cost").is_some());
            assert!(rt.find("cleaner-explainer-banner-never-touches").is_some());

            let report = audit_runtime_layout(&rt, (960.0, 620.0));
            assert!(
                report.overflow_elements.is_empty(),
                "[{lang:?}] overflow: {:#?}",
                report.overflow_elements
            );
            assert!(
                report.debug_leak_texts.is_empty(),
                "[{lang:?}] debug leaks: {:#?}",
                report.debug_leak_texts
            );
        }
    }
}
