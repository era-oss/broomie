//! GPU-accelerated WGSL `ElementShader` shimmer skeleton loaders with automatic reduced-motion
//! and HighContrast static fallbacks.

use std::sync::OnceLock;

use broomie_core::Language;
use broomie_i18n::tr;
use rune::{El, ElementShader, ShaderSpec, col, el, row};

use crate::components::inspector::apply_card_surface;
use crate::theme::BroomieTheme;

/// Content-addressed WGSL fragment shader that sweeps a smooth diagonal sheen across skeleton
/// placeholders at display refresh rate using `u_rune.time`.
///
/// Uniform slots (`rune_param`):
/// - `0`: cycles per second (`speed`)
/// - `1`: highlight intensity (`0.0..=0.6`)
/// - `2`: normalized phase offset (`0.0..=1.0`) for staggered rows/cards
/// - `3`: highlight target sign (`>= 0.0` mixes toward white; `< 0.0` mixes toward black)
pub const SKELETON_SHIMMER_WGSL: &str = r#"
@fragment
fn fs_main(in: RuneShaderIn) -> @location(0) vec4<f32> {
    let base = rune_sample_srgb(in.uv);
    if (base.a <= 0.001) {
        return vec4<f32>(0.0);
    }
    let speed = max(rune_param(0u), 0.1);
    let intensity = clamp(rune_param(1u), 0.0, 0.65);
    let phase_offset = rune_param(2u);
    let dir_sign = rune_param(3u);

    let cycle = fract(u_rune.time * speed + phase_offset);
    let sweep_center = cycle * 2.2 - 0.6;
    let diag = in.uv.x * 0.82 + in.uv.y * 0.18;
    let dist = abs(diag - sweep_center);
    let band = 1.0 - smoothstep(0.0, 0.28, dist);
    let shimmer = band * band * intensity;

    let target = select(vec3<f32>(0.0), vec3<f32>(1.0), dir_sign >= 0.0);
    let lit = clamp(mix(base.rgb, target, shimmer), vec3<f32>(0.0), vec3<f32>(1.0));
    return rune_from_srgb(vec4<f32>(lit, base.a));
}
"#;

fn shimmer_spec() -> &'static ShaderSpec {
    static SPEC: OnceLock<ShaderSpec> = OnceLock::new();
    SPEC.get_or_init(|| ShaderSpec::new(SKELETON_SHIMMER_WGSL))
}

/// Builds a clock-driven [`ElementShader`] configured for `theme` and staggered `phase_offset`.
pub fn shimmer_shader(theme: &BroomieTheme, phase_offset: f32) -> ElementShader {
    let intensity = if theme.dark { 0.16 } else { 0.52 };
    let phase = if phase_offset.is_finite() {
        phase_offset.rem_euclid(1.0)
    } else {
        0.0
    };
    ElementShader::new(shimmer_spec())
        .with_clock()
        .uniform_f32(0.58)
        .uniform_f32(intensity)
        .uniform_f32(phase)
        .uniform_f32(1.0)
}

/// Renders a single shimmer skeleton block with optional explicit `width` (or full parent width
/// when `None`), `height`, corner `radius`, and staggered shimmer `phase_offset`.
///
/// Automatically falls back to a calm static placeholder (no GPU animation clock) when
/// `reduced_motion == true` or `theme.is_high_contrast()`.
pub fn skeleton_block_phased(
    theme: &BroomieTheme,
    key: &str,
    width: Option<f32>,
    height: f32,
    radius: f32,
    phase_offset: f32,
    reduced_motion: bool,
) -> El {
    let k = &theme.kit;
    let fill = if theme.dark {
        k.c.layer_02
    } else {
        k.c.layer_03
    };
    let mut block = el()
        .key(key.to_string())
        .h(height.max(4.0))
        .radius(radius.max(0.0))
        .continuous_corners()
        .fill(fill)
        .a11y_hidden();

    block = match width {
        Some(w) => block.w(w.max(4.0)),
        None => block.w_full().min_w(0.0),
    };

    if theme.is_high_contrast() {
        block = block.border(1.0, k.c.border_weak);
    }

    if !reduced_motion && theme.allows_glass() {
        block = block.shader(shimmer_shader(theme, phase_offset));
    }

    block
}

/// Renders a single shimmer skeleton placeholder block with default phase `0.0`.
pub fn skeleton_block(
    theme: &BroomieTheme,
    key: &str,
    width: Option<f32>,
    height: f32,
    radius: f32,
    reduced_motion: bool,
) -> El {
    skeleton_block_phased(theme, key, width, height, radius, 0.0, reduced_motion)
}

/// Renders a responsive row of `count` KPI card skeletons matching [`crate::components::inspector::MetricTile`].
pub fn skeleton_kpi_row(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    count: usize,
    reduced_motion: bool,
) -> El {
    let k = &theme.kit;
    let count = count.clamp(1, 8);
    let mut strip = row()
        .key(key.to_string())
        .role("status")
        .label(tr(lang, "skeleton.loading_metrics"))
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .flex_wrap();

    for idx in 0..count {
        let phase = idx as f32 * 0.14;
        let tile = col()
            .key(format!("{key}-tile-{idx}"))
            .grow(1.0)
            .min_w(165.0)
            .padding(14.0)
            .gap(8.0)
            .child(skeleton_block_phased(
                theme,
                &format!("{key}-tile-{idx}-title"),
                Some(88.0),
                11.0,
                4.0,
                phase,
                reduced_motion,
            ))
            .child(skeleton_block_phased(
                theme,
                &format!("{key}-tile-{idx}-value"),
                Some(118.0),
                24.0,
                6.0,
                phase + 0.06,
                reduced_motion,
            ))
            .child(skeleton_block_phased(
                theme,
                &format!("{key}-tile-{idx}-detail"),
                Some(140.0),
                11.0,
                4.0,
                phase + 0.12,
                reduced_motion,
            ));
        strip = strip.child(apply_card_surface(tile, theme, k.radius.lg));
    }
    strip
}

/// Renders a card-wrapped table skeleton with a header strip and `rows` staggered table rows.
pub fn skeleton_table_rows(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    rows: usize,
    reduced_motion: bool,
) -> El {
    let k = &theme.kit;
    let rows = rows.clamp(1, 20);
    let mut list = col()
        .key(key.to_string())
        .role("status")
        .label(tr(lang, "skeleton.loading_items"))
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(10.0);

    // Table header bar
    list = list.child(
        row()
            .key(format!("{key}-header"))
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .center_y()
            .child(skeleton_block_phased(
                theme,
                &format!("{key}-hdr-0"),
                Some(140.0),
                12.0,
                4.0,
                0.0,
                reduced_motion,
            ))
            .child(el().grow(1.0).min_w(0.0))
            .child(skeleton_block_phased(
                theme,
                &format!("{key}-hdr-1"),
                Some(72.0),
                12.0,
                4.0,
                0.08,
                reduced_motion,
            ))
            .child(skeleton_block_phased(
                theme,
                &format!("{key}-hdr-2"),
                Some(64.0),
                12.0,
                4.0,
                0.16,
                reduced_motion,
            )),
    );

    let title_widths = [0.46_f32, 0.58, 0.40, 0.52, 0.48, 0.62];
    for idx in 0..rows {
        let phase = (idx as f32 * 0.09) % 1.0;
        let name_frac = title_widths[idx % title_widths.len()];
        let path_frac = (name_frac * 0.65).max(0.24);
        let row_el =
            row()
                .key(format!("{key}-row-{idx}"))
                .w_full()
                .min_w(0.0)
                .py(4.0)
                .gap(12.0)
                .center_y()
                .child(skeleton_block_phased(
                    theme,
                    &format!("{key}-row-{idx}-chk"),
                    Some(16.0),
                    16.0,
                    4.0,
                    phase,
                    reduced_motion,
                ))
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(5.0)
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .child(el().grow(name_frac).min_w(48.0).child(
                                    skeleton_block_phased(
                                        theme,
                                        &format!("{key}-row-{idx}-name"),
                                        None,
                                        13.0,
                                        4.0,
                                        phase + 0.04,
                                        reduced_motion,
                                    ),
                                ))
                                .child(el().grow(1.0 - name_frac).min_w(0.0)),
                        )
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .child(el().grow(path_frac).min_w(36.0).child(
                                    skeleton_block_phased(
                                        theme,
                                        &format!("{key}-row-{idx}-path"),
                                        None,
                                        10.0,
                                        3.0,
                                        phase + 0.08,
                                        reduced_motion,
                                    ),
                                ))
                                .child(el().grow(1.0 - path_frac).min_w(0.0)),
                        ),
                )
                .child(skeleton_block_phased(
                    theme,
                    &format!("{key}-row-{idx}-badge"),
                    Some(58.0),
                    18.0,
                    6.0,
                    phase + 0.12,
                    reduced_motion,
                ))
                .child(skeleton_block_phased(
                    theme,
                    &format!("{key}-row-{idx}-size"),
                    Some(66.0),
                    14.0,
                    4.0,
                    phase + 0.16,
                    reduced_motion,
                ));
        list = list.child(row_el);
    }

    apply_card_surface(list, theme, k.radius.lg)
}

/// Renders a Space Lens treemap mosaic skeleton with proportional continuous-corner cells.
pub fn skeleton_treemap(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    height: f32,
    reduced_motion: bool,
) -> El {
    let k = &theme.kit;
    let h = height.max(140.0);
    let inner_h = (h - 20.0).max(120.0);
    let top_h = (inner_h * 0.56).floor();
    let bot_h = (inner_h - top_h - 6.0).max(40.0);

    let mosaic = row()
        .key(key.to_string())
        .role("status")
        .label(tr(lang, "skeleton.scanning_disk"))
        .w_full()
        .min_w(0.0)
        .h(h)
        .padding(10.0)
        .gap(6.0)
        .child(
            // Dominant left block (~48%)
            el().grow(4.8)
                .shrink()
                .min_w(0.0)
                .h(inner_h)
                .child(skeleton_block_phased(
                    theme,
                    &format!("{key}-cell-0"),
                    None,
                    inner_h,
                    k.radius.md,
                    0.0,
                    reduced_motion,
                )),
        )
        .child(
            // Right stacked mosaic (~52%)
            col()
                .grow(5.2)
                .shrink()
                .min_w(0.0)
                .h(inner_h)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .h(top_h)
                        .gap(6.0)
                        .child(el().grow(6.0).shrink().min_w(0.0).h(top_h).child(
                            skeleton_block_phased(
                                theme,
                                &format!("{key}-cell-1"),
                                None,
                                top_h,
                                k.radius.md,
                                0.14,
                                reduced_motion,
                            ),
                        ))
                        .child(el().grow(4.0).shrink().min_w(0.0).h(top_h).child(
                            skeleton_block_phased(
                                theme,
                                &format!("{key}-cell-2"),
                                None,
                                top_h,
                                k.radius.md,
                                0.28,
                                reduced_motion,
                            ),
                        )),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .h(bot_h)
                        .gap(6.0)
                        .child(el().grow(3.5).shrink().min_w(0.0).h(bot_h).child(
                            skeleton_block_phased(
                                theme,
                                &format!("{key}-cell-3"),
                                None,
                                bot_h,
                                k.radius.sm,
                                0.42,
                                reduced_motion,
                            ),
                        ))
                        .child(el().grow(3.5).shrink().min_w(0.0).h(bot_h).child(
                            skeleton_block_phased(
                                theme,
                                &format!("{key}-cell-4"),
                                None,
                                bot_h,
                                k.radius.sm,
                                0.56,
                                reduced_motion,
                            ),
                        ))
                        .child(el().grow(3.0).shrink().min_w(0.0).h(bot_h).child(
                            skeleton_block_phased(
                                theme,
                                &format!("{key}-cell-5"),
                                None,
                                bot_h,
                                k.radius.sm,
                                0.70,
                                reduced_motion,
                            ),
                        )),
                ),
        );

    apply_card_surface(mosaic, theme, k.radius.lg)
}

#[cfg(test)]
mod tests {
    use broomie_core::ThemeKind;
    use rune::{Cx, El, Env, Runtime, col};

    use super::{
        SKELETON_SHIMMER_WGSL, shimmer_shader, skeleton_block, skeleton_kpi_row,
        skeleton_table_rows, skeleton_treemap,
    };
    use crate::theme::BroomieTheme;

    #[test]
    fn shimmer_shader_uses_clock_and_stable_content_hash() {
        let dark = BroomieTheme::resolve(ThemeKind::Adaptive, true);
        let light = BroomieTheme::resolve(ThemeKind::StudioLight, false);
        let s1 = shimmer_shader(&dark, 0.15);
        let s2 = shimmer_shader(&light, 0.45);
        assert!(s1.uses_clock());
        assert!(s2.uses_clock());
        assert_eq!(s1.spec().content_hash(), s2.spec().content_hash());
        assert_eq!(s1.spec().entry_point(), "fs_main");
        assert_eq!(s1.uniform_data().len(), 4);
        assert_eq!(s2.uniform_data().len(), 4);
        assert!(SKELETON_SHIMMER_WGSL.contains("fn fs_main"));
        assert!(
            SKELETON_SHIMMER_WGSL.contains("smoothstep(0.0, 0.28"),
            "WGSL smoothstep must have low < high"
        );
    }

    #[test]
    fn skeleton_primitives_render_cleanly_across_themes_and_reduced_motion() {
        for (kind, system_dark, reduced_motion) in [
            (ThemeKind::Adaptive, true, false),
            (ThemeKind::StudioLight, false, false),
            (ThemeKind::HighContrast, true, false),
            (ThemeKind::Adaptive, true, true),
        ] {
            let theme = BroomieTheme::resolve(kind, system_dark);

            fn render_all(state: &(BroomieTheme, bool), _: &mut Cx<(BroomieTheme, bool)>) -> El {
                let (t, rm) = state;
                col()
                    .w_full()
                    .gap(12.0)
                    .padding(12.0)
                    .child(skeleton_block(t, "sk-single", Some(160.0), 18.0, 6.0, *rm))
                    .child(skeleton_kpi_row(
                        t,
                        broomie_core::Language::En,
                        "sk-kpis",
                        4,
                        *rm,
                    ))
                    .child(skeleton_table_rows(
                        t,
                        broomie_core::Language::En,
                        "sk-table",
                        5,
                        *rm,
                    ))
                    .child(skeleton_treemap(
                        t,
                        broomie_core::Language::En,
                        "sk-treemap",
                        240.0,
                        *rm,
                    ))
            }

            let mut rt = Runtime::new(
                (theme, reduced_motion),
                render_all,
                (1080.0, 900.0),
                Env::new(system_dark, 1.0),
            );
            rt.set_system_reduced_motion(reduced_motion);
            rt.frame(0.0);
            rt.frame(0.016);

            assert!(rt.find("sk-single").is_some(), "{kind:?} missing sk-single");
            assert!(rt.find("sk-kpis").is_some(), "{kind:?} missing sk-kpis");
            assert!(
                rt.find("sk-kpis-tile-3").is_some(),
                "{kind:?} missing 4th KPI tile"
            );
            assert!(rt.find("sk-table").is_some(), "{kind:?} missing sk-table");
            assert!(
                rt.find("sk-table-row-4").is_some(),
                "{kind:?} missing 5th table row"
            );
            assert!(
                rt.find("sk-treemap").is_some(),
                "{kind:?} missing sk-treemap"
            );
            assert!(
                rt.find("sk-treemap-cell-5").is_some(),
                "{kind:?} missing treemap cell 5"
            );
        }
    }
}
