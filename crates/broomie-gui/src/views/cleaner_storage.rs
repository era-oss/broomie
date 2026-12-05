//! Redesigned Cloud Storage & Local Cache (`F02`) and Domain Storage Inspector (`F14`) 2.0 views.
//!
//! Powered by Broomie Design System 2.0 primitives:
//! - Unified `MetricTile` KPI strips (`MetricTileSize::Compact` with `RollingText` & tabular numerals)
//! - `InteractiveRow` hover-grouped list rows strictly separating checkbox Select vs row click Inspect
//! - 3-segment Cloud Storage visual mental model (Hydrated Local vs Sync Cache vs Cloud-Only 0 B)
//! - `unified_empty_state` with primary Scan CTA buttons
//! - Zero horizontal overflows across `960x620`, `1280x820`, `1728x1117@2x` and all 8 themes.

use broomie_core::Language;
use broomie_core::cleaners::{CleanItem, CleanMethod, DomainStorageEntry};
use broomie_core::platform::CloudProvider;
use broomie_i18n::tr;
use rune::{Color, El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, TextInput, glyphs,
};

use crate::components::inspector::{
    InteractiveRow, MetricTileSize, SortPillItem, callout_banner, h_divider, metric_tile_v2,
    neutral_badge, risk_badge, section_card, sort_controls_bar, status_pill,
};
use crate::state::{
    CloudSortBy, DomainFilterMode, DomainSortBy, GuiAction, GuiListKind, GuiState, format_bytes,
};
use crate::theme::BroomieTheme;
use crate::views::cleaner::{empty_state_card, outcome_subtitle_color, render_clean_outcome_badge};
use crate::views::pagination_bar_with_page_size;
use crate::widgets::GuiHost;

const DOMAIN_PAGE_SIZE: usize = 20;
const CLOUD_ITEM_PAGE_SIZE: usize = 16;

fn format_cloud_provider(lang: Language, provider: CloudProvider) -> &'static str {
    match provider {
        CloudProvider::ICloud => "iCloud Drive",
        CloudProvider::OneDrive => "OneDrive",
        CloudProvider::Dropbox => "Dropbox",
        CloudProvider::GoogleDrive => "Google Drive",
        CloudProvider::Other => match lang {
            Language::En => "Cloud Storage",
            Language::Vi => "Lưu trữ đám mây",
        },
    }
}

fn provider_accent_color(theme: &BroomieTheme, provider: CloudProvider) -> Color {
    let k = &theme.kit;
    match provider {
        CloudProvider::ICloud => k.c.info.fg,
        CloudProvider::OneDrive => k.c.text_accent,
        CloudProvider::Dropbox => theme.chart_palette[5],
        CloudProvider::GoogleDrive => k.c.success.fg,
        CloudProvider::Other => k.c.text_muted,
    }
}

fn provider_key_slug(provider: CloudProvider) -> &'static str {
    match provider {
        CloudProvider::ICloud => "icloud",
        CloudProvider::OneDrive => "onedrive",
        CloudProvider::Dropbox => "dropbox",
        CloudProvider::GoogleDrive => "google-drive",
        CloudProvider::Other => "other",
    }
}

fn browser_badge_colors(theme: &BroomieTheme, browser: &str) -> (Color, Color, Color) {
    let k = &theme.kit;
    let lower = browser.to_ascii_lowercase();
    if lower.contains("chrome") || lower.contains("chromium") {
        (k.c.info.fg, k.c.info.bg, k.c.info.border)
    } else if lower.contains("firefox") || lower.contains("zen") {
        (k.c.warning.fg, k.c.warning.bg, k.c.warning.border)
    } else if lower.contains("brave") {
        (k.c.danger.fg, k.c.danger.bg, k.c.danger.border)
    } else if lower.contains("safari") || lower.contains("arc") || lower.contains("edge") {
        (k.c.text_accent, k.c.layer_01, k.c.border_muted)
    } else {
        (k.c.text_base, k.c.layer_01, k.c.border_muted)
    }
}

fn compact_kpi_tile(
    theme: &BroomieTheme,
    key: &str,
    title: &str,
    value: impl Into<String>,
    detail: impl Into<String>,
    accent: Option<Color>,
    rolling: bool,
    reduced_motion: bool,
) -> El {
    let mut tile = metric_tile_v2(key, title, value)
        .size(MetricTileSize::Compact)
        .detail(detail)
        .rolling(rolling)
        .reduced_motion(reduced_motion);
    if let Some(c) = accent {
        tile = tile.accent(c);
    }
    tile.build(theme).shrink()
}

fn stacked_footprint_bar(theme: &BroomieTheme, total_ratio: f32, segments: &[(f32, Color)]) -> El {
    let k = &theme.kit;
    let track = el()
        .w_full()
        .min_w(0.0)
        .h(6.0)
        .radius(3.0)
        .continuous_corners()
        .fill(if theme.is_high_contrast() {
            k.c.bg_deep
        } else {
            k.c.layer_03
        });

    let positive: Vec<(f32, Color)> = segments
        .iter()
        .copied()
        .filter(|(w, _)| w.is_finite() && *w > 0.0)
        .collect();
    if positive.is_empty() || total_ratio <= 0.0 {
        return track;
    }

    let clamped = total_ratio.clamp(0.03, 1.0);
    let mut fill_row = row().w_frac(clamped).h(6.0).gap(1.0);
    for (idx, (weight, color)) in positive.iter().enumerate() {
        let mut seg = el().grow(*weight).min_w(2.0).h(6.0).fill(*color);
        if idx == 0 && positive.len() == 1 {
            seg = seg.radius(3.0);
        } else if idx == 0 || idx + 1 == positive.len() {
            seg = seg.radius(2.0);
        }
        fill_row = fill_row.child(seg);
    }

    track.child(fill_row)
}

fn legend_chip(
    theme: &BroomieTheme,
    dot_color: Color,
    label: &str,
    value: impl Into<String>,
) -> El {
    let k = &theme.kit;
    let val = value.into();
    let mut chip = row()
        .shrink()
        .min_w(0.0)
        .h(20.0)
        .px(7.0)
        .gap(5.0)
        .center_y()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            el().size(6.0, 6.0)
                .radius(3.0)
                .fill(dot_color)
                .a11y_hidden(),
        )
        .child(text(label).font(k.ty.small).color(k.c.text_muted));
    if !val.is_empty() {
        chip = chip.child(text(val).font(theme.ty_mono_num).color(k.c.text_base));
    }
    chip
}

fn filter_pill<S: GuiHost>(
    theme: &BroomieTheme,
    key: String,
    label: impl Into<String>,
    active: bool,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    Button::new(label.into())
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Mini)
        .on_press_tx(on_press)
        .build(&theme.kit)
        .key(key)
}

/// Backward-compatible wrapper rendering **Cloud Storage & Local Cache** (`F02`).
#[allow(dead_code)]
pub(crate) fn render_cloud_storage_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    render_cloud_storage_card_with_motion(state, theme, false, dispatch)
}

/// Renders the upgraded **Cloud Storage & Local Cache 2.0** card honoring `reduced_motion`.
pub(crate) fn render_cloud_storage_card_with_motion<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let scan_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanCloudStorage);
        })
        .build(k)
        .key("cloud-storage-refresh-btn");

    let cloud_items_all = state.cloud_clean_items();
    let has_summary_data = state.cloud_storage.as_ref().is_some_and(|s| {
        !s.providers.is_empty()
            || s.total_hydrated_bytes > 0
            || s.total_dataless_placeholders > 0
            || s.total_cache_bytes > 0
    });

    let body = if !has_summary_data && cloud_items_all.is_empty() {
        let cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::SPARKLE)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanCloudStorage);
            })
            .build(k)
            .key("cloud-storage-empty-cta");
        empty_state_card(
            theme,
            "cloud-storage-empty",
            &glyphs::SPARKLE,
            Some(k.c.info.fg),
            tr(lang, "cloud.title"),
            tr(lang, "cloud.empty"),
            Some(cta),
        )
    } else {
        render_cloud_storage_body(state, theme, lang, reduced_motion, dispatch)
    };

    section_card(
        theme,
        "cloud-storage-card",
        tr(lang, "cloud.title"),
        Some(tr(lang, "cloud.subtitle").to_string()),
        Some(k.c.info.fg),
        Some(&glyphs::SPARKLE),
        vec![scan_btn],
        body,
    )
}

fn render_cloud_storage_body<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let summary = state.cloud_storage.clone().unwrap_or_default();
    let cloud_items_all = state.cloud_clean_items();
    let cloud_stats = state.cloud_selection_stats();

    let mut content = col().w_full().min_w(0.0).gap(12.0);

    // 1. Reassuring safety explanation banner
    content = content.child(callout_banner(
        theme,
        "cloud-storage-safety-banner",
        tr(lang, "cloud.reclaim_local"),
        tr(lang, "cloud.safety_note"),
        k.c.info.fg,
        k.c.info.bg,
        k.c.info.border,
        Vec::new(),
    ));

    // 2. Hero Summary KPI Strip (unified MetricTile Compact + RollingText)
    let provider_count = summary.providers.len();
    let hydrated_detail = match lang {
        Language::En => format!(
            "{} file(s) • {} provider(s)",
            summary.total_hydrated_files, provider_count
        ),
        Language::Vi => format!(
            "{} tệp • {} dịch vụ",
            summary.total_hydrated_files, provider_count
        ),
    };
    let cache_detail = match lang {
        Language::En => "Sync temp & content caches".to_string(),
        Language::Vi => "Cache đồng bộ nội bộ".to_string(),
    };
    let placeholder_detail = match lang {
        Language::En => "0 B local SSD used".to_string(),
        Language::Vi => "0 B dung lượng SSD cục bộ".to_string(),
    };
    let selected_detail = match lang {
        Language::En => format!(
            "{} / {} item(s)",
            cloud_stats.section_selected_count, cloud_stats.section_count
        ),
        Language::Vi => format!(
            "{} / {} mục",
            cloud_stats.section_selected_count, cloud_stats.section_count
        ),
    };

    content = content.child(
        row()
            .key("cloud-storage-kpi-strip")
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .child(compact_kpi_tile(
                theme,
                "cloud-kpi-hydrated",
                tr(lang, "cloud.hydrated_local"),
                format_bytes(summary.total_hydrated_bytes),
                hydrated_detail,
                Some(k.c.info.fg),
                true,
                reduced_motion,
            ))
            .child(compact_kpi_tile(
                theme,
                "cloud-kpi-cache",
                tr(lang, "cloud.internal_cache"),
                format_bytes(summary.total_cache_bytes),
                cache_detail,
                Some(k.c.warning.fg),
                true,
                reduced_motion,
            ))
            .child(compact_kpi_tile(
                theme,
                "cloud-kpi-placeholders",
                tr(lang, "cloud.placeholders"),
                summary.total_dataless_placeholders.to_string(),
                placeholder_detail,
                Some(k.c.success.fg),
                false,
                reduced_motion,
            ))
            .child(compact_kpi_tile(
                theme,
                "cloud-kpi-selected",
                tr(lang, "cloud.selected_reclaimable"),
                format_bytes(cloud_stats.section_selected_bytes),
                selected_detail,
                Some(k.c.text_accent),
                true,
                reduced_motion,
            )),
    );

    // 3. Provider Breakdown Cards (Hydrated Local vs Sync Cache vs Cloud-Only visual model)
    if !summary.providers.is_empty() {
        let max_prov_bytes = summary
            .providers
            .iter()
            .map(|p| p.hydrated_bytes.saturating_add(p.cache_bytes))
            .max()
            .unwrap_or(1)
            .max(1);

        let mut providers_col = col()
            .key("cloud-providers-list")
            .w_full()
            .min_w(0.0)
            .gap(8.0);

        for (idx, prov) in summary.providers.iter().enumerate() {
            let name = format_cloud_provider(lang, prov.provider);
            let accent = provider_accent_color(theme, prov.provider);
            let local_total = prov.hydrated_bytes.saturating_add(prov.cache_bytes);
            let bar_ratio = if local_total > 0 {
                (local_total as f32 / max_prov_bytes as f32).clamp(0.05, 1.0)
            } else if prov.dataless_placeholders > 0 {
                0.15
            } else {
                0.0
            };
            let is_filtered = state.cloud_provider_filter == Some(prov.provider);
            let prov_kind = prov.provider;

            let mut badges = row()
                .shrink()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(status_pill(
                    theme,
                    name,
                    accent,
                    k.c.layer_01,
                    accent.mix(k.c.border_weak, 0.45),
                ));

            if prov.hydrated_bytes > 0 {
                badges = badges.child(status_pill(
                    theme,
                    tr(lang, "cloud.status_dehydrate_safe"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                ));
            }
            if prov.cache_bytes > 0 {
                badges = badges.child(status_pill(
                    theme,
                    tr(lang, "cloud.status_local_cache"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            }
            if prov.dataless_placeholders > 0 {
                badges = badges.child(status_pill(
                    theme,
                    tr(lang, "cloud.status_cloud_synced"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ));
            }

            let mut header_row = row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(badges)
                .child(spacer())
                .child(
                    text(format_bytes(local_total))
                        .font(theme.ty_mono_num)
                        .color(accent),
                );

            if prov.hydrated_bytes > 0 {
                let evict_label = match lang {
                    Language::En => "Evict Local Copies (Safe)",
                    Language::Vi => "Giải phóng bản cục bộ (An toàn)",
                };
                let prov_filter = prov_kind;
                header_row = header_row.child(
                    Button::new(evict_label)
                        .variant(if is_filtered {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetCloudProviderFilter(Some(prov_filter)));
                            if s.gui().cloud_clean_items().is_empty() {
                                dispatch(s, tx, GuiAction::ScanCloudCleanItems);
                            }
                        })
                        .build(k)
                        .key(format!("cloud-provider-evict-btn-{idx}")),
                );
            }

            let mut metrics_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(legend_chip(
                    theme,
                    k.c.info.fg,
                    tr(lang, "cloud.hydrated_local"),
                    format!(
                        "{} ({})",
                        format_bytes(prov.hydrated_bytes),
                        prov.hydrated_files
                    ),
                ))
                .child(legend_chip(
                    theme,
                    k.c.warning.fg,
                    tr(lang, "cloud.internal_cache"),
                    format_bytes(prov.cache_bytes),
                ))
                .child(legend_chip(
                    theme,
                    k.c.success.fg,
                    tr(lang, "cloud.placeholders"),
                    prov.dataless_placeholders.to_string(),
                ));

            if !prov.roots.is_empty() {
                let roots_text = prov
                    .roots
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("  •  ");
                metrics_row = metrics_row.child(
                    text(roots_text)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full(),
                );
            }

            // Show Hydrated (blue) + Cache (amber) + Cloud-Only indicator (green) proportionally.
            let cloud_weight = if prov.dataless_placeholders > 0 {
                if local_total == 0 {
                    1.0
                } else {
                    (local_total as f32 * 0.08).max(1.0)
                }
            } else {
                0.0
            };

            let card = col()
                .key(format!("cloud-provider-row-{idx}"))
                .role("button")
                .label(match lang {
                    Language::En => format!(
                        "{name}: {} hydrated ({} files), {} dataless placeholders, {} cache",
                        format_bytes(prov.hydrated_bytes),
                        prov.hydrated_files,
                        prov.dataless_placeholders,
                        format_bytes(prov.cache_bytes)
                    ),
                    Language::Vi => format!(
                        "{name}: {} bản cục bộ ({} tệp), {} tệp chỉ trên đám mây, {} bộ nhớ đệm",
                        format_bytes(prov.hydrated_bytes),
                        prov.hydrated_files,
                        prov.dataless_placeholders,
                        format_bytes(prov.cache_bytes)
                    ),
                })
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(7.0)
                .radius(k.radius.md)
                .continuous_corners()
                .fill(k.c.layer_02)
                .hover_fill(k.c.layer_03)
                .border(
                    1.0,
                    if is_filtered {
                        k.c.border_focus
                    } else {
                        k.c.border_muted
                    },
                )
                .hover_border(if theme.is_high_contrast() {
                    k.c.border_strong
                } else {
                    accent.alpha(0.55)
                })
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let next = if s.gui().cloud_provider_filter == Some(prov_kind) {
                        None
                    } else {
                        Some(prov_kind)
                    };
                    dispatch(s, tx, GuiAction::SetCloudProviderFilter(next));
                })
                .child(header_row)
                .child(stacked_footprint_bar(
                    theme,
                    bar_ratio,
                    &[
                        (prov.hydrated_bytes as f32, k.c.info.fg),
                        (prov.cache_bytes as f32, k.c.warning.fg),
                        (cloud_weight, k.c.success.fg),
                    ],
                ))
                .child(metrics_row);

            providers_col = providers_col.child(card);
        }

        content = content.child(providers_col);
    }

    // 4. Actionable Cloud Items Section (Dehydratable files & internal caches)
    if cloud_items_all.is_empty() {
        content = content.child(h_divider(theme)).child(
            row()
                .key("cloud-items-scan-prompt")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.md)
                .continuous_corners()
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    text(tr(lang, "cloud.scan_items_hint"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .shrink()
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "cloud.scan_items_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanCloudCleanItems);
                        })
                        .build(k)
                        .key("cloud-scan-items-btn"),
                ),
        );
    } else {
        content = content
            .child(h_divider(theme))
            .child(render_cloud_items_section(state, theme, lang, dispatch));
    }

    content
}

fn render_cloud_items_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let all_cloud = state.cloud_clean_items();
    let filtered = state.filtered_cloud_clean_items();
    let stats = state.cloud_selection_stats();
    let all_selected = state.are_all_filtered_cloud_items_selected();

    // Collect distinct providers present across summary + items
    let mut providers_present = Vec::new();
    for item in &all_cloud {
        let p = GuiState::cloud_item_provider(item);
        if !providers_present.contains(&p) {
            providers_present.push(p);
        }
    }

    let search_box = el().w(230.0).shrink().min_w(140.0).child(
        TextInput::new(&state.widgets.cloud_search_edit)
            .placeholder(tr(lang, "cloud.search_placeholder"))
            .label(tr(lang, "cloud.search_placeholder"))
            .leading_icon(&glyphs::SEARCH)
            .clear_button()
            .width(None)
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.cloud_search_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let q = s.gui().widgets.cloud_search_edit.text.clone();
                dispatch(s, tx, GuiAction::SetCloudSearchQuery(q));
            })
            .build(k)
            .key("cloud-search-input"),
    );

    let mut filter_pills = row()
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .flex_wrap()
        .child(filter_pill(
            theme,
            "cloud-filter-all".to_string(),
            format!("{} ({})", tr(lang, "cloud.all_providers"), all_cloud.len()),
            state.cloud_provider_filter.is_none(),
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetCloudProviderFilter(None));
            },
        ));

    for prov in providers_present {
        let count = all_cloud
            .iter()
            .filter(|i| GuiState::cloud_item_provider(i) == prov)
            .count();
        let active = state.cloud_provider_filter == Some(prov);
        filter_pills = filter_pills.child(filter_pill(
            theme,
            format!("cloud-filter-{}", provider_key_slug(prov)),
            format!("{} ({count})", format_cloud_provider(lang, prov)),
            active,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetCloudProviderFilter(Some(prov)));
            },
        ));
    }

    let action_bar = row()
        .key("cloud-items-action-bar")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(search_box)
        .child(filter_pills)
        .child(spacer())
        .child(
            Button::new(tr(
                lang,
                if all_selected {
                    "gui.cleaner.deselect_all"
                } else {
                    "gui.cleaner.select_all"
                },
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(filtered.is_empty())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSelectAllCloudItems);
            })
            .build(k)
            .key("cloud-select-all-btn"),
        )
        .child(
            Button::new(format!(
                "{} ({})",
                tr(lang, "cloud.clean_selected"),
                stats.section_selected_count
            ))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .disabled(stats.section_selected_count == 0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RequestCleanCloudItems);
            })
            .build(k)
            .key("cloud-clean-btn"),
        );

    let cloud_sort_items: Vec<SortPillItem<'_>> = CloudSortBy::ALL
        .iter()
        .map(|&sort_by| SortPillItem {
            label: tr(lang, sort_by.i18n_key()),
            key: format!("cloud-sort-{}", sort_by.key_slug()),
            active: state.cloud_sort_by == sort_by,
            action: GuiAction::SetCloudSortBy(sort_by),
        })
        .collect();
    let cloud_sort_bar = sort_controls_bar(
        theme,
        lang,
        "cloud-sort-bar",
        &cloud_sort_items,
        state.cloud_sort_desc,
        "cloud-sort-dir-btn",
        GuiAction::ToggleCloudSortDir,
        dispatch,
    );

    let mut section = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(action_bar)
        .child(cloud_sort_bar);

    if filtered.is_empty() {
        return section.child(empty_state_card(
            theme,
            "cloud-items-filter-empty",
            &glyphs::SEARCH,
            Some(k.c.info.fg),
            tr(lang, "cloud.title"),
            tr(lang, "cloud.no_item_match"),
            None,
        ));
    }

    let max_bytes = filtered
        .iter()
        .map(|i| i.size_bytes)
        .max()
        .unwrap_or(1)
        .max(1);
    let (start, end, pager) = pagination_bar_with_page_size(
        theme,
        "cloud-items",
        GuiListKind::CloudItems,
        filtered.len(),
        CLOUD_ITEM_PAGE_SIZE,
        state,
        dispatch,
    );

    let mut rows_col = col().w_full().min_w(0.0).gap(4.0);
    for (idx, item) in filtered[start..end].iter().enumerate() {
        rows_col = rows_col.child(render_cloud_item_row(
            state, theme, lang, idx, item, max_bytes, dispatch,
        ));
    }

    section = section.child(rows_col);
    if let Some(p) = pager {
        section = section.child(p);
    }
    section
}

fn render_cloud_item_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    idx: usize,
    item: &CleanItem,
    max_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let checked = state.is_item_selected(&item.id);
    let focused = state.selected_cleaner_item_id.as_deref() == Some(item.id.as_str());
    let prov = GuiState::cloud_item_provider(item);
    let prov_accent = provider_accent_color(theme, prov);
    let is_dehydrate = matches!(item.method, CleanMethod::CloudDehydrate);
    let ratio = (item.size_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
    let bar_color = if is_dehydrate {
        k.c.info.fg
    } else {
        k.c.warning.fg
    };

    let id_toggle = item.id.clone();
    let id_inspect = item.id.clone();
    let path_reveal = item.path.clone();
    let path_copy = item.path.clone();

    let mut title_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(&item.label)
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .wrap()
                .shrink(),
        )
        .child(status_pill(
            theme,
            format_cloud_provider(lang, prov),
            prov_accent,
            k.c.layer_01,
            prov_accent.mix(k.c.border_weak, 0.45),
        ))
        .child(if is_dehydrate {
            status_pill(
                theme,
                tr(lang, "cloud.status_dehydrate_safe"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            )
        } else {
            status_pill(
                theme,
                tr(lang, "cloud.method_internal_cache"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
        })
        .child(risk_badge(theme, item.risk));

    if let Some(outcome) = state.cleaner_item_outcome(&item.id)
        && let Some(badge) =
            render_clean_outcome_badge(theme, lang, outcome, format!("cloud-item-outcome-{idx}"))
    {
        title_row = title_row.child(badge);
    }

    let (subtitle, subtitle_color) = if let Some(outcome) = state.cleaner_item_outcome(&item.id)
        && let Some(reason) = outcome.error.as_deref()
    {
        (
            format!("{reason} · {}", item.path.display()),
            outcome_subtitle_color(theme, outcome),
        )
    } else {
        (
            match lang {
                Language::En => format!("{} file(s) · {}", item.file_count, item.path.display()),
                Language::Vi => format!("{} tệp · {}", item.file_count, item.path.display()),
            },
            k.c.text_muted,
        )
    };

    let info_col = col()
        .role("button")
        .label(format!(
            "{} — {} — {}",
            item.label,
            format_bytes(item.size_bytes),
            item.path.display()
        ))
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectCleanerItem(id_inspect.clone()));
        })
        .child(title_row)
        .child(stacked_footprint_bar(theme, ratio, &[(1.0, bar_color)]))
        .child(
            text(subtitle)
                .font(theme.ty_mono_path)
                .color(subtitle_color)
                .wrap()
                .w_full(),
        );

    let reveal_lbl = match lang {
        Language::En => "Reveal",
        Language::Vi => "Mở thư mục",
    };
    let copy_lbl = match lang {
        Language::En => "Copy",
        Language::Vi => "Chép",
    };

    InteractiveRow::new(
        format!("cloud-item-row-{idx}"),
        format!("{} ({})", item.label, format_bytes(item.size_bytes)),
        info_col,
    )
    .selected(focused || checked)
    .accent(prov_accent)
    .padding(10.0, 9.0)
    .leading(
        Checkbox::new(checked)
            .label(&item.label)
            .hide_label()
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleCleanItem(id_toggle.clone()));
            })
            .build(k)
            .key(format!("cloud-item-checkbox-{idx}")),
    )
    .hover_action(
        IconButton::new(&glyphs::FOLDER)
            .variant(IconButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .label(reveal_lbl)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RevealPath(path_reveal.clone()));
            })
            .build(k),
    )
    .hover_action(
        IconButton::new(&glyphs::COPY)
            .variant(IconButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .label(copy_lbl)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CopyPathToClipboard(path_copy.clone()));
            })
            .build(k),
    )
    .trailing(
        text(format_bytes(item.size_bytes))
            .font(theme.ty_mono_num)
            .color(k.c.text_accent),
    )
    .build(theme)
    .border(
        1.0,
        if focused {
            k.c.border_focus
        } else if checked {
            k.c.info.border
        } else {
            k.c.border_muted
        },
    )
}

/// Backward-compatible wrapper rendering **Domain Storage Inspector** (`F14`).
#[allow(dead_code)]
pub(crate) fn render_browser_domains_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    render_browser_domains_card_with_motion(state, theme, false, dispatch)
}

/// Renders the upgraded **Domain Storage Inspector 2.0** card honoring `reduced_motion`.
pub(crate) fn render_browser_domains_card_with_motion<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectBrowserDomainStorage);
        })
        .build(k)
        .key("privacy-domains-refresh-btn");

    let body = if state.browser_domains.is_empty() {
        let cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::EYE)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectBrowserDomainStorage);
            })
            .build(k)
            .key("privacy-domains-empty-cta");
        empty_state_card(
            theme,
            "privacy-domains-empty",
            &glyphs::EYE,
            Some(k.c.info.fg),
            tr(lang, "privacy.domains"),
            tr(lang, "privacy_domains.empty_hint"),
            Some(cta),
        )
    } else {
        render_browser_domains_body(state, theme, lang, reduced_motion, dispatch)
    };

    section_card(
        theme,
        "cleaner-browser-domains-card",
        tr(lang, "privacy.domains"),
        Some(tr(lang, "privacy_domains.subtitle").to_string()),
        Some(k.c.info.fg),
        Some(&glyphs::EYE),
        vec![refresh_btn],
        body,
    )
}

fn render_browser_domains_body<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let stats = state.domain_storage_stats();
    let domains = state.filtered_browser_domains();
    let browsers = state.available_domain_browsers();
    let all_selected = state.are_all_filtered_domains_selected();

    // 1. Hero Overview Summary Strip (unified MetricTile Compact + RollingText)
    let total_detail = match lang {
        Language::En => format!(
            "{} domain(s) • {} cookies • {} history",
            stats.total_domains, stats.total_cookies, stats.total_history
        ),
        Language::Vi => format!(
            "{} tên miền • {} cookie • {} lịch sử",
            stats.total_domains, stats.total_cookies, stats.total_history
        ),
    };
    let protected_detail = match lang {
        Language::En => format!("{} domain(s) allowlisted", stats.protected_count),
        Language::Vi => format!("{} tên miền giữ lại", stats.protected_count),
    };
    let unprotected_detail = match lang {
        Language::En => format!("{} domain(s) prunable", stats.unprotected_count),
        Language::Vi => format!("{} tên miền có thể dọn", stats.unprotected_count),
    };
    let selected_detail = match lang {
        Language::En => format!("{} domain(s)", stats.selected_count),
        Language::Vi => format!("{} tên miền", stats.selected_count),
    };

    let kpi_strip = row()
        .key("browser-domain-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .child(compact_kpi_tile(
            theme,
            "browser-domain-kpi-total",
            tr(lang, "privacy_domains.total_footprint"),
            format_bytes(stats.total_bytes),
            total_detail,
            Some(k.c.info.fg),
            true,
            reduced_motion,
        ))
        .child(compact_kpi_tile(
            theme,
            "browser-domain-kpi-protected",
            tr(lang, "privacy_domains.protected"),
            format_bytes(stats.protected_bytes),
            protected_detail,
            Some(k.c.success.fg),
            true,
            reduced_motion,
        ))
        .child(compact_kpi_tile(
            theme,
            "browser-domain-kpi-unprotected",
            tr(lang, "privacy_domains.unprotected"),
            format_bytes(stats.unprotected_bytes),
            unprotected_detail,
            Some(k.c.warning.fg),
            true,
            reduced_motion,
        ))
        .child(compact_kpi_tile(
            theme,
            "browser-domain-kpi-selected",
            tr(lang, "privacy_domains.selected"),
            format_bytes(stats.selected_bytes),
            selected_detail,
            Some(k.c.text_accent),
            true,
            reduced_motion,
        ));

    // 2. Search + Filter Pills + Sort Controls
    let search_input = el().w(220.0).shrink().min_w(140.0).child(
        TextInput::new(&state.widgets.domain_search_edit)
            .placeholder(tr(lang, "privacy_domains.search_placeholder"))
            .label(tr(lang, "privacy_domains.search_placeholder"))
            .leading_icon(&glyphs::SEARCH)
            .clear_button()
            .width(None)
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.domain_search_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let q = s.gui().widgets.domain_search_edit.text.clone();
                dispatch(s, tx, GuiAction::SetDomainSearchQuery(q));
            })
            .build(k)
            .key("browser-domain-search-input"),
    );

    let mut mode_pills = row()
        .key("browser-domain-mode-filters")
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .flex_wrap();
    for mode in DomainFilterMode::ALL {
        let count = match mode {
            DomainFilterMode::All => stats.total_domains,
            DomainFilterMode::Protected => stats.protected_count,
            DomainFilterMode::Unprotected => stats.unprotected_count,
            DomainFilterMode::SuggestedLogins => state
                .browser_domains
                .iter()
                .filter(|e| e.is_suggested_login)
                .count(),
        };
        let key_slug = match mode {
            DomainFilterMode::All => "all",
            DomainFilterMode::Protected => "protected",
            DomainFilterMode::Unprotected => "unprotected",
            DomainFilterMode::SuggestedLogins => "suggested",
        };
        mode_pills = mode_pills.child(filter_pill(
            theme,
            format!("browser-domain-filter-{key_slug}"),
            format!("{} ({count})", tr(lang, mode.i18n_key())),
            state.domain_filter_mode == mode,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetDomainFilterMode(mode));
            },
        ));
    }

    let domain_sort_items: Vec<SortPillItem<'_>> = DomainSortBy::ALL
        .iter()
        .map(|&sort| SortPillItem {
            label: tr(lang, sort.i18n_key()),
            key: format!("browser-domain-sort-{}", sort.key_slug()),
            active: state.domain_sort_by == sort,
            action: GuiAction::SetDomainSortBy(sort),
        })
        .collect();
    let sort_pills = sort_controls_bar(
        theme,
        lang,
        "browser-domain-sort-pills",
        &domain_sort_items,
        state.domain_sort_desc,
        "browser-domain-sort-dir-btn",
        GuiAction::ToggleDomainSortDir,
        dispatch,
    );

    let mut controls_col = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(search_input)
            .child(mode_pills)
            .child(spacer())
            .child(sort_pills),
    );

    if browsers.len() > 1 {
        let mut browser_row = row()
            .key("browser-domain-browser-filters")
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .center_y()
            .flex_wrap()
            .child(filter_pill(
                theme,
                "browser-domain-browser-all".to_string(),
                tr(lang, "privacy_domains.all_browsers"),
                state.domain_browser_filter.is_none(),
                move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDomainBrowserFilter(None));
                },
            ));
        for b in &browsers {
            let b_clone = b.clone();
            let active = state
                .domain_browser_filter
                .as_deref()
                .is_some_and(|cur| cur.eq_ignore_ascii_case(&b_clone));
            let slug = b_clone.to_ascii_lowercase().replace(' ', "-");
            browser_row = browser_row.child(filter_pill(
                theme,
                format!("browser-domain-browser-{slug}"),
                b_clone.clone(),
                active,
                move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetDomainBrowserFilter(Some(b_clone.clone())),
                    );
                },
            ));
        }
        controls_col = controls_col.child(browser_row);
    }

    // 3. Batch Selection & Action Bar + Legend
    let selected_vec: Vec<String> = state.selected_browser_domains.iter().cloned().collect();
    let selected_unprotected_count = state
        .browser_domains
        .iter()
        .filter(|e| {
            state.selected_browser_domains.contains(&e.domain)
                && !(e.is_allowlisted || state.is_domain_allowlisted(&e.domain))
        })
        .count();
    let selected_protected_count = state
        .browser_domains
        .iter()
        .filter(|e| {
            state.selected_browser_domains.contains(&e.domain)
                && (e.is_allowlisted || state.is_domain_allowlisted(&e.domain))
        })
        .count();
    let suggested_unprotected: Vec<String> = state
        .browser_domains
        .iter()
        .filter(|e| {
            e.is_suggested_login && !(e.is_allowlisted || state.is_domain_allowlisted(&e.domain))
        })
        .map(|e| e.domain.clone())
        .collect();
    let privacy_clean_items = state.browser_privacy_clean_items();

    let mut action_bar = row()
        .key("browser-domain-action-bar")
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            Button::new(tr(
                lang,
                if all_selected {
                    "gui.cleaner.deselect_all"
                } else {
                    "gui.cleaner.select_all"
                },
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(domains.is_empty())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSelectAllDomains);
            })
            .build(k)
            .key("browser-domain-select-all-btn"),
        );

    if selected_unprotected_count > 0 {
        let sel_add = selected_vec.clone();
        action_bar = action_bar.child(
            Button::new(format!(
                "{} ({selected_unprotected_count})",
                tr(lang, "privacy_domains.protect_selected")
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&glyphs::LOCK)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::BatchSetDomainAllowlist {
                        domains: sel_add.clone(),
                        protect: true,
                    },
                );
            })
            .build(k)
            .key("browser-domain-protect-selected-btn"),
        );
    }

    if selected_protected_count > 0 {
        let sel_rem = selected_vec;
        action_bar = action_bar.child(
            Button::new(format!(
                "{} ({selected_protected_count})",
                tr(lang, "privacy_domains.unprotect_selected")
            ))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::BatchSetDomainAllowlist {
                        domains: sel_rem.clone(),
                        protect: false,
                    },
                );
            })
            .build(k)
            .key("browser-domain-unprotect-selected-btn"),
        );
    }

    if !suggested_unprotected.is_empty() {
        let sug_cnt = suggested_unprotected.len();
        action_bar = action_bar.child(
            Button::new(format!(
                "{} ({sug_cnt})",
                tr(lang, "privacy_domains.protect_suggested")
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&glyphs::CHECK)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::BatchSetDomainAllowlist {
                        domains: suggested_unprotected.clone(),
                        protect: true,
                    },
                );
            })
            .build(k)
            .key("browser-domain-protect-suggested-btn"),
        );
    }

    action_bar = action_bar.child(spacer()).child(
        Button::new(tr(lang, "privacy_domains.clean_unprotected"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .disabled(privacy_clean_items.is_empty())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RequestCleanBrowserPrivacy);
            })
            .build(k)
            .key("browser-domain-clean-btn"),
    );

    // Storage color legend strip
    let legend_row = row()
        .key("browser-domain-legend")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(legend_chip(
            theme,
            k.c.info.fg,
            tr(lang, "privacy_domains.local_storage"),
            "",
        ))
        .child(legend_chip(
            theme,
            theme.chart_palette[5],
            tr(lang, "privacy_domains.indexed_db"),
            "",
        ))
        .child(legend_chip(
            theme,
            k.c.warning.fg,
            tr(lang, "privacy_domains.service_worker"),
            "",
        ));

    let mut out = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(kpi_strip)
        .child(controls_col)
        .child(action_bar)
        .child(legend_row);

    if domains.is_empty() {
        return out.child(empty_state_card(
            theme,
            "browser-domains-filter-empty",
            &glyphs::SEARCH,
            Some(k.c.info.fg),
            tr(lang, "privacy.domains"),
            tr(lang, "privacy_domains.no_match"),
            None,
        ));
    }

    let max_bytes = stats.max_domain_bytes.max(1);
    let (start, end, pager) = pagination_bar_with_page_size(
        theme,
        "browser-domains",
        GuiListKind::BrowserDomains,
        domains.len(),
        DOMAIN_PAGE_SIZE,
        state,
        dispatch,
    );

    let mut dcol = col().w_full().min_w(0.0).gap(5.0);
    for (idx, entry) in domains[start..end].iter().enumerate() {
        dcol = dcol.child(render_domain_row(
            state, theme, lang, idx, entry, max_bytes, dispatch,
        ));
    }

    out = out.child(dcol);
    if let Some(p) = pager {
        out = out.child(p);
    }
    out
}

fn render_domain_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    idx: usize,
    entry: &DomainStorageEntry,
    max_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let allowlisted = entry.is_allowlisted || state.is_domain_allowlisted(&entry.domain);
    let checked = state.selected_browser_domains.contains(&entry.domain);
    let focused = state
        .selected_browser_domain
        .as_deref()
        .is_some_and(|d| d.eq_ignore_ascii_case(&entry.domain));

    let dom_select = entry.domain.clone();
    let dom_inspect = entry.domain.clone();
    let dom_allowlist = entry.domain.clone();

    // Top row: Domain name + individual browser pills + protection status pill
    let mut header_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(&entry.domain)
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .wrap()
                .shrink(),
        );

    for browser in &entry.browsers {
        let (fg, bg, border) = browser_badge_colors(theme, browser);
        header_row = header_row.child(status_pill(theme, browser, fg, bg, border));
    }

    if allowlisted {
        header_row = header_row.child(status_pill(
            theme,
            tr(lang, "privacy_domains.protected"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ));
    } else if entry.is_suggested_login {
        header_row = header_row.child(status_pill(
            theme,
            tr(lang, "privacy_domains.suggested"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    } else {
        header_row = header_row.child(neutral_badge(
            theme,
            tr(lang, "privacy_domains.unprotected"),
        ));
    }

    // Proportional stacked footprint bar
    let bar_ratio = if entry.total_bytes > 0 {
        (entry.total_bytes as f32 / max_bytes as f32).clamp(0.03, 1.0)
    } else {
        0.0
    };
    let bar = stacked_footprint_bar(
        theme,
        bar_ratio,
        &[
            (entry.local_storage_bytes as f32, k.c.info.fg),
            (entry.indexed_db_bytes as f32, theme.chart_palette[5]),
            (entry.service_worker_bytes as f32, k.c.warning.fg),
        ],
    );

    // Readable storage-type breakdown chips
    let mut chips = row().w_full().min_w(0.0).gap(5.0).center_y().flex_wrap();
    if entry.cookie_count > 0 || entry.total_bytes == 0 {
        chips = chips.child(legend_chip(
            theme,
            if allowlisted {
                k.c.success.fg
            } else {
                k.c.text_muted
            },
            tr(lang, "privacy_domains.cookies"),
            entry.cookie_count.to_string(),
        ));
    }
    if entry.history_count > 0 {
        chips = chips.child(legend_chip(
            theme,
            k.c.text_faint,
            tr(lang, "privacy_domains.history"),
            entry.history_count.to_string(),
        ));
    }
    if entry.local_storage_bytes > 0 {
        chips = chips.child(legend_chip(
            theme,
            k.c.info.fg,
            tr(lang, "privacy_domains.local_storage"),
            format_bytes(entry.local_storage_bytes),
        ));
    }
    if entry.indexed_db_bytes > 0 {
        chips = chips.child(legend_chip(
            theme,
            theme.chart_palette[5],
            tr(lang, "privacy_domains.indexed_db"),
            format_bytes(entry.indexed_db_bytes),
        ));
    }
    if entry.service_worker_bytes > 0 {
        chips = chips.child(legend_chip(
            theme,
            k.c.warning.fg,
            tr(lang, "privacy_domains.service_worker"),
            format_bytes(entry.service_worker_bytes),
        ));
    }

    let center_col = col()
        .role("button")
        .label(match lang {
            Language::En => format!(
                "{} ({}) — {} cookies, {}",
                entry.domain,
                entry.browsers.join(", "),
                entry.cookie_count,
                format_bytes(entry.total_bytes)
            ),
            Language::Vi => format!(
                "{} ({}) — {} cookie, {}",
                entry.domain,
                entry.browsers.join(", "),
                entry.cookie_count,
                format_bytes(entry.total_bytes)
            ),
        })
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SelectBrowserDomain(Some(dom_inspect.clone())),
            );
        })
        .child(header_row)
        .child(bar)
        .child(chips);

    let size_text = if entry.total_bytes > 0 {
        format_bytes(entry.total_bytes)
    } else {
        tr(lang, "privacy_domains.cookies_history_only").to_string()
    };

    let allowlist_btn_label = if allowlisted {
        tr(lang, "privacy_domains.unprotect_btn")
    } else {
        tr(lang, "privacy_domains.protect_btn")
    };

    let trailing_col = row()
        .shrink()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(size_text)
                .font(theme.ty_mono_num)
                .color(if entry.total_bytes > 0 {
                    k.c.text_accent
                } else {
                    k.c.text_muted
                }),
        )
        .child(
            Button::new(allowlist_btn_label)
                .variant(if allowlisted {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .icon(if allowlisted {
                    &glyphs::LOCK
                } else {
                    &glyphs::CHECK
                })
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleDomainAllowlist(dom_allowlist.clone()),
                    );
                })
                .build(k)
                .key(format!("browser-domain-allowlist-btn-{idx}")),
        );

    let border_color = if focused {
        k.c.border_focus
    } else if allowlisted {
        k.c.success.border
    } else if checked {
        k.c.info.border
    } else {
        k.c.border_muted
    };

    InteractiveRow::new(
        format!("browser-domain-row-{idx}"),
        match lang {
            Language::En => format!(
                "{} ({}) — {} cookies, {}",
                entry.domain,
                entry.browsers.join(", "),
                entry.cookie_count,
                format_bytes(entry.total_bytes)
            ),
            Language::Vi => format!(
                "{} ({}) — {} cookie, {}",
                entry.domain,
                entry.browsers.join(", "),
                entry.cookie_count,
                format_bytes(entry.total_bytes)
            ),
        },
        center_col,
    )
    .selected(focused || allowlisted)
    .accent(if allowlisted {
        k.c.success.fg
    } else {
        k.c.info.fg
    })
    .padding(10.0, 9.0)
    .leading(
        Checkbox::new(checked)
            .label(&entry.domain)
            .hide_label()
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleDomainSelection(dom_select.clone()));
            })
            .build(k)
            .key(format!("browser-domain-checkbox-{idx}")),
    )
    .trailing(trailing_col)
    .build(theme)
    .border(1.0, border_color)
}
