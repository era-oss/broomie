//! Reusable Per-Server Turn-1 MCP Context-Tax Profiler Card (`crates/broomie-gui`).
//!
//! Designed for mounting in the Agents hub (`views/agents.rs`) without coupling to
//! view-specific state. Follows Broomie Design System 2.0 layout invariants:
//! - `.role("region")` (never `"toolbar"`).
//! - Narrow-pane (`960×620`) and `1.15×` font-scale safe wrapping and truncation.
//! - Zero hardcoded user-facing strings (7-language `broomie-i18n` keys).

use broomie_core::Language;
use broomie_core::monitor::McpServerContextTax;
use broomie_i18n::{tr, tr_fmt};
use rune::{El, col, row, text};

use crate::theme::BroomieTheme;

/// Read-only view props for [`render_mcp_context_tax_card`].
#[derive(Debug, Clone)]
pub struct McpContextTaxCardProps<'a> {
    pub servers: &'a [McpServerContextTax],
    pub max_rows: usize,
}

impl<'a> McpContextTaxCardProps<'a> {
    /// Creates props displaying up to 12 servers sorted by Turn-1 token tax.
    #[must_use]
    pub const fn new(servers: &'a [McpServerContextTax]) -> Self {
        Self {
            servers,
            max_rows: 12,
        }
    }
}

fn format_tokens_compact(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.2}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}K", tokens as f64 / 1_000.0)
    } else {
        tokens.to_string()
    }
}

fn attribution_source_label(source: &str, lang: Language) -> &'static str {
    match source {
        "baseline_manifest" => tr(lang, "mcp_tax.source_baseline"),
        "broomie_profile" => tr(lang, "mcp_tax.source_profile"),
        _ => tr(lang, "mcp_tax.source_heuristic"),
    }
}

fn pill_badge(
    key: String,
    label: String,
    fg: rune::Color,
    bg: rune::Color,
    border: rune::Color,
    theme: &BroomieTheme,
) -> El {
    let k = &theme.kit;
    row()
        .key(key)
        .shrink()
        .min_w(0.0)
        .px(7.0)
        .py(2.0)
        .radius(999.0)
        .fill(bg)
        .border(1.0, border)
        .child(
            text(label)
                .font(k.ty.small_medium)
                .color(fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

/// Renders the self-contained Per-Server Turn-1 MCP Context-Tax Profiler Card.
#[must_use]
pub fn render_mcp_context_tax_card(
    props: McpContextTaxCardProps<'_>,
    theme: &BroomieTheme,
    lang: Language,
) -> El {
    let k = &theme.kit;
    let title = tr(lang, "mcp_tax.title");
    let subtitle = tr(lang, "mcp_tax.subtitle");

    let total_tokens: u64 = props.servers.iter().map(|s| s.turn1_schema_tokens).sum();
    let total_weekly_usd: f64 = props.servers.iter().map(|s| s.estimated_weekly_usd).sum();
    let summary_text = tr_fmt(
        lang,
        "mcp_tax.summary_badge",
        &[
            ("servers", &props.servers.len().to_string()),
            ("tokens", &format_tokens_compact(total_tokens)),
            ("usd", &format!("{total_weekly_usd:.2}")),
        ],
    );

    let header_row = row()
        .key("mcp-context-tax-header")
        .w_full()
        .flex_wrap()
        .justify_between()
        .center_y()
        .gap(8.0)
        .min_w(0.0)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(title)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(subtitle)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
        .child(pill_badge(
            "mcp-context-tax-summary-pill".to_string(),
            summary_text,
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
            theme,
        ));

    let mut body_col = col()
        .key("mcp-context-tax-rows")
        .w_full()
        .gap(6.0)
        .min_w(0.0);

    if props.servers.is_empty() {
        body_col = body_col.child(
            text(tr(lang, "mcp_tax.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, srv) in props.servers.iter().take(props.max_rows).enumerate() {
            let high_tax = srv.turn1_schema_tokens >= 6_000;
            let (accent_fg, accent_bg, accent_border) = if high_tax {
                (k.c.warning.fg, k.c.warning.bg, k.c.warning.border)
            } else {
                (k.c.text_muted, k.c.layer_02, k.c.border_weak)
            };

            let mode_label = if srv.is_projected {
                tr(lang, "mcp_tax.projected_badge").to_string()
            } else {
                tr_fmt(
                    lang,
                    "mcp_tax.observed_badge",
                    &[("sessions", &srv.weekly_sessions_observed.to_string())],
                )
            };

            let meta_badges = row()
                .flex_wrap()
                .gap(6.0)
                .center_y()
                .shrink()
                .min_w(0.0)
                .child(
                    text(srv.server_name.clone())
                        .font(k.ty.body_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(pill_badge(
                    format!("mcp-tax-harness-{idx}"),
                    srv.harness_id.clone(),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                    theme,
                ))
                .child(pill_badge(
                    format!("mcp-tax-src-{idx}"),
                    attribution_source_label(&srv.attribution_source, lang).to_string(),
                    k.c.text_muted,
                    k.c.layer_01,
                    k.c.border_weak,
                    theme,
                ))
                .child(pill_badge(
                    format!("mcp-tax-mode-{idx}"),
                    mode_label,
                    accent_fg,
                    accent_bg,
                    accent_border,
                    theme,
                ));

            let mut info_col = col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(meta_badges)
                .child(
                    text(srv.config_path.display().to_string())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );

            if let Some(ref rec) = srv.recommendation {
                info_col = info_col.child(
                    text(rec.clone())
                        .font(k.ty.small)
                        .color(k.c.warning.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }

            let metrics_txt = tr_fmt(
                lang,
                "mcp_tax.row_metrics",
                &[
                    ("tools", &srv.tools_count.to_string()),
                    ("tokens", &format_tokens_compact(srv.turn1_schema_tokens)),
                    ("share", &format!("{:.0}", srv.share_of_harness_pct)),
                    ("usd", &format!("{:.2}", srv.estimated_weekly_usd)),
                ],
            );

            let metrics_row = row()
                .flex_wrap()
                .gap(6.0)
                .center_y()
                .shrink()
                .min_w(0.0)
                .child(
                    text(metrics_txt)
                        .font(k.ty.small_medium)
                        .color(if high_tax {
                            k.c.warning.fg
                        } else {
                            k.c.text_base
                        })
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );

            let item_row = row()
                .key(format!("mcp-context-tax-row-{idx}"))
                .w_full()
                .flex_wrap()
                .justify_between()
                .center_y()
                .gap(10.0)
                .px(10.0)
                .py(8.0)
                .radius(8.0)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .min_w(0.0)
                .child(info_col)
                .child(metrics_row);

            body_col = body_col.child(item_row);
        }
    }

    col()
        .key("mcp-context-tax-card")
        .role("region")
        .label(title)
        .w_full()
        .px(14.0)
        .py(14.0)
        .gap(10.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .min_w(0.0)
        .child(header_row)
        .child(body_col)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use broomie_core::ThemeKind;
    use rune::{Cx, Env, Runtime};

    use super::*;

    struct TaxCardTestState {
        servers: Vec<McpServerContextTax>,
        lang: Language,
    }

    fn view_tax_card(s: &TaxCardTestState, _cx: &mut Cx<TaxCardTestState>) -> El {
        let theme = BroomieTheme::resolve_with_font_scale(ThemeKind::Adaptive, true, 1.15);
        col()
            .w_full()
            .px(16.0)
            .py(16.0)
            .child(render_mcp_context_tax_card(
                McpContextTaxCardProps::new(&s.servers),
                &theme,
                s.lang,
            ))
    }

    fn sample_servers() -> Vec<McpServerContextTax> {
        vec![
            McpServerContextTax {
                harness_id: "claude".to_string(),
                server_name: "broomie".to_string(),
                config_path: PathBuf::from("/Users/developer/.claude.json"),
                transport: "stdio".to_string(),
                tools_count: 66,
                turn1_schema_tokens: 19_800,
                share_of_harness_pct: 71.7,
                estimated_weekly_usd: 2.34,
                weekly_sessions_observed: 28,
                is_projected: false,
                attribution_source: "broomie_profile".to_string(),
                recommendation: Some(
                    "Switch to `broomie mcp --profile core|dev|security` to cut Turn-1 schema tokens by ~75%"
                        .to_string(),
                ),
            },
            McpServerContextTax {
                harness_id: "cursor".to_string(),
                server_name: "github".to_string(),
                config_path: PathBuf::from("/Users/developer/.cursor/mcp.json"),
                transport: "stdio".to_string(),
                tools_count: 26,
                turn1_schema_tokens: 7_800,
                share_of_harness_pct: 100.0,
                estimated_weekly_usd: 0.46,
                weekly_sessions_observed: 0,
                is_projected: true,
                attribution_source: "baseline_manifest".to_string(),
                recommendation: None,
            },
            McpServerContextTax {
                harness_id: "zed".to_string(),
                server_name: "postgres".to_string(),
                config_path: PathBuf::from("/Users/developer/.config/zed/settings.json"),
                transport: "stdio".to_string(),
                tools_count: 6,
                turn1_schema_tokens: 1_650,
                share_of_harness_pct: 100.0,
                estimated_weekly_usd: 0.10,
                weekly_sessions_observed: 0,
                is_projected: true,
                attribution_source: "heuristic".to_string(),
                recommendation: None,
            },
        ]
    }

    #[test]
    fn mcp_context_tax_card_renders_cleanly_at_narrow_width_and_scaled_fonts_across_languages() {
        let servers = sample_servers();
        for lang in [
            Language::En,
            Language::Vi,
            Language::Ja,
            Language::ZhCn,
            Language::De,
            Language::Fr,
            Language::Es,
        ] {
            let state = TaxCardTestState {
                servers: servers.clone(),
                lang,
            };
            let mut rt = Runtime::new(state, view_tax_card, (960.0, 620.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            let card_el = rt
                .find("mcp-context-tax-card")
                .expect("mcp-context-tax-card present");
            assert!(card_el.0 <= 960.0, "card overflowed 960px in {lang:?}");
            for el in rt.elements() {
                assert!(
                    el.rect[2] <= 961.0,
                    "element {:?} overflowed narrow 960px container in {lang:?}: {:?}",
                    el.key,
                    el.rect
                );
            }
        }
    }
}
