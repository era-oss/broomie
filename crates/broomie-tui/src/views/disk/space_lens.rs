use broomie_core::analyzer::{
    DiskColorMode, FileAgeBucket, FileVisualCategory, classify_file_age_bucket,
    classify_file_visual_category,
};
use broomie_core::{Language, SafetyGuard};
use chrono::{DateTime, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, BasketPathStatus, FocusPane};
use crate::components::widgets::{
    checkbox_span_with, compute_viewport_window, format_bytes_for, fractional_bar,
    render_inline_search_bar, render_windowed_table,
};
use crate::i18n::{format_datetime, format_number, tr, tr_fmt, tr_plural_args};
use crate::theme::ThemePalette;

use super::should_show_split_inspector;

pub(super) fn disk_node_color_tag(
    mode: DiskColorMode,
    path: &std::path::Path,
    is_dir: bool,
    modified_at: Option<DateTime<Utc>>,
    ratio: f64,
    now: DateTime<Utc>,
    palette: &ThemePalette,
) -> (&'static str, Color) {
    match mode {
        DiskColorMode::ByType => {
            let cat = classify_file_visual_category(path);
            match cat {
                FileVisualCategory::Media => ("[Media]", palette.accent),
                FileVisualCategory::Archive => ("[Archive]", palette.warning),
                FileVisualCategory::Code => ("[Code]", palette.info),
                FileVisualCategory::Document => ("[Doc]", palette.success),
                FileVisualCategory::AppOrBinary => ("[App]", palette.accent_secondary),
                FileVisualCategory::SystemOrCache => ("[Cache]", palette.danger),
                FileVisualCategory::Other => {
                    if is_dir {
                        ("[Dir]", palette.info)
                    } else {
                        ("[Other]", palette.fg_muted)
                    }
                }
            }
        }
        DiskColorMode::ByAge => match classify_file_age_bucket(modified_at, now) {
            FileAgeBucket::FreshLt30d => ("[<30d]", palette.success),
            FileAgeBucket::Recent30To180d => ("[30-180d]", palette.info),
            FileAgeBucket::Aging180To365d => ("[180-365d]", palette.warning),
            FileAgeBucket::StaleGt1y => ("[>1y]", palette.danger),
            FileAgeBucket::Unknown => ("[?age]", palette.fg_muted),
        },
        DiskColorMode::BySize => {
            let pct = ratio * 100.0;
            if pct >= 50.0 {
                ("[>=50%]", palette.danger)
            } else if pct >= 20.0 {
                ("[>=20%]", palette.warning)
            } else if pct >= 5.0 {
                ("[>=5%]", palette.accent)
            } else {
                ("[<5%]", palette.fg_muted)
            }
        }
    }
}

pub(super) fn render_space_lens_summary_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &ThemePalette,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let lang = state.language;
    let mut spans = Vec::new();
    if let Some(bd) = &state.volume_space_breakdown {
        spans.push(Span::styled(
            format!(
                "{}: {} ",
                tr(lang, "space_lens.scanned"),
                format_bytes_for(lang, bd.scanned_bytes)
            ),
            Style::default().fg(palette.info),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.purgeable"),
                format_bytes_for(lang, bd.purgeable_bytes)
            ),
            Style::default().fg(palette.success),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.apfs_snapshots"),
                format_bytes_for(lang, bd.apfs_local_snapshots_bytes)
            ),
            Style::default().fg(palette.warning),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.other_volumes"),
                format_bytes_for(lang, bd.container_other_volumes_bytes)
            ),
            palette.muted_style(),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.unreadable_hidden"),
                format_bytes_for(lang, bd.unreadable_or_hidden_bytes)
            ),
            Style::default().fg(palette.danger),
        ));
        if let Some(ref rec) = bd.reconciliation {
            spans.push(Span::styled(
                format!(
                    "│ {}: {:.1}% ",
                    tr(lang, "space_lens.reconciled_pct"),
                    rec.reconciled_percent
                ),
                Style::default().fg(if rec.has_significant_discrepancy {
                    palette.warning
                } else {
                    palette.success
                }),
            ));
        }
    }
    if let Some(pkg) = &state.package_ownership {
        if !spans.is_empty() {
            spans.push(Span::raw(" │ "));
        }
        spans.push(Span::styled(
            format!(
                "{}: {} · {}: {} ",
                tr(lang, "pkg_lens.packaged"),
                pkg.pkg_owned_files,
                tr(lang, "pkg_lens.unpackaged"),
                pkg.unpackaged_files
            ),
            Style::default().fg(palette.info),
        ));
    }
    let basket_badge = tr_fmt(
        lang,
        "tui_m.disk_basket_bar",
        &[
            ("title", tr(lang, "tui_m.disk_sub_basket_short")),
            (
                "items",
                &tr_plural_args(lang, "tui_p.count_items", state.collector_basket.len(), &[]),
            ),
            (
                "bytes",
                &format_bytes_for(lang, state.collector_basket.total_bytes()),
            ),
        ],
    );
    if !spans.is_empty() {
        spans.push(Span::raw(" │ "));
    }
    spans.push(Span::styled(
        basket_badge,
        if state.collector_basket.is_empty() {
            palette.muted_style()
        } else {
            palette.pill_accent_style()
        },
    ));
    let reflink_reclaimable = state
        .disk_scan_extras
        .as_ref()
        .map_or(0, |e| e.reflink_reclaimable_bytes);
    if reflink_reclaimable > 0 {
        spans.push(Span::raw(" │ "));
        spans.push(Span::styled(
            format!(
                "[Reflink] {}: {} [W]",
                tr(lang, "worktree.reflink_badge"),
                format_bytes_for(lang, reflink_reclaimable)
            ),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.surface_style()),
        area,
    );
}

pub(super) fn append_volume_space_breakdown_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(bd) = &state.volume_space_breakdown else {
        return;
    };
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        tr(lang, "space_lens.breakdown_title"),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(tr_fmt(
        lang,
        "tui_m.disk_vol_used_avail",
        &[
            ("mount", &bd.mount_point.display().to_string()),
            ("fs", &bd.filesystem),
            ("used", &format_bytes_for(lang, bd.used_bytes)),
            ("avail", &format_bytes_for(lang, bd.available_bytes)),
            ("free", tr(lang, "monitor.free_short")),
        ],
    )));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.scanned")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes_for(lang, bd.scanned_bytes),
            Style::default().fg(palette.info),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.purgeable")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes_for(lang, bd.purgeable_bytes),
            Style::default().fg(palette.success),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.apfs_snapshots")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes_for(lang, bd.apfs_local_snapshots_bytes),
            Style::default().fg(palette.warning),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.other_volumes")),
            palette.muted_style(),
        ),
        Span::raw(format_bytes_for(lang, bd.container_other_volumes_bytes)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.unreadable_hidden")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes_for(lang, bd.unreadable_or_hidden_bytes),
            Style::default().fg(palette.danger),
        ),
    ]));
    if let Some(ref rec) = bd.reconciliation {
        lines.push(Line::from(Span::styled(
            format!("  ▸ {}", tr(lang, "space_lens.reconciliation_title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.reconciled_pct")),
                palette.muted_style(),
            ),
            Span::styled(
                format!("{:.1}%", rec.reconciled_percent),
                Style::default().fg(if rec.has_significant_discrepancy {
                    palette.warning
                } else {
                    palette.success
                }),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.unexplained_residual")),
                palette.muted_style(),
            ),
            Span::raw(format_bytes_for(lang, rec.unexplained_residual_bytes)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.perm_denied_dirs")),
                palette.muted_style(),
            ),
            Span::raw(format!(
                "{} ({})",
                rec.permission_denied_count,
                format_bytes_for(lang, rec.permission_denied_estimated_bytes)
            )),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.sparse_clone_delta")),
                palette.muted_style(),
            ),
            Span::raw(format_signed_i128_bytes(
                lang,
                rec.sparse_clone_hardlink_delta_bytes,
            )),
        ]));
        if rec.has_significant_discrepancy {
            lines.push(Line::from(Span::styled(
                format!("    ! {}", tr(lang, "space_lens.discrepancy_warn")),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
        }
    }
    if let Some(ref btrfs) = bd.btrfs_audit {
        lines.push(Line::from(Span::styled(
            format!("  ▸ {}", tr(lang, "btrfs.audit_title")),
            Style::default().fg(palette.info),
        )));
        if let Some(ref meta) = btrfs.metadata {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.metadata_alloc")),
                    palette.muted_style(),
                ),
                Span::styled(
                    tr_fmt(
                        lang,
                        "tui_m.btrfs_meta_alloc_vals",
                        &[
                            (
                                "used",
                                &broomie_core::analyzer::format_btrfs_binary_bytes(meta.bytes_used),
                            ),
                            (
                                "total",
                                &broomie_core::analyzer::format_btrfs_binary_bytes(
                                    meta.total_bytes,
                                ),
                            ),
                            ("pct", &format!("{:.1}", meta.usage_percent())),
                            (
                                "sparse",
                                &broomie_core::analyzer::format_btrfs_binary_bytes(
                                    meta.sparse_bytes,
                                ),
                            ),
                            ("profile", &meta.profile_label),
                        ],
                    ),
                    Style::default().fg(if meta.is_bloated() {
                        palette.warning
                    } else {
                        palette.accent
                    }),
                ),
            ]));
            if meta.is_dup {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("    • {}: ", tr(lang, "btrfs.metadata_dup_impact")),
                        palette.muted_style(),
                    ),
                    Span::raw(tr_fmt(
                        lang,
                        "tui_m.btrfs_meta_dup_vals",
                        &[
                            (
                                "used",
                                &broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_used),
                            ),
                            (
                                "total",
                                &broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_total),
                            ),
                            ("mult", &meta.dup_multiplier.to_string()),
                            (
                                "sparse",
                                &broomie_core::analyzer::format_btrfs_binary_bytes(
                                    meta.physical_sparse_bytes,
                                ),
                            ),
                        ],
                    )),
                ]));
            }
            if let Some(ref ex) = meta.exclusive_operation {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("    • {}: ", tr(lang, "btrfs.balance_status")),
                        palette.muted_style(),
                    ),
                    Span::raw(ex.clone()),
                ]));
            }
        }
        if !btrfs.snapper_configs.is_empty() {
            let cfgs: Vec<String> = btrfs
                .snapper_configs
                .iter()
                .map(|c| format!("{} ({})", c.name, c.subvolume.display()))
                .collect();
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.snapper_configs")),
                    palette.muted_style(),
                ),
                Span::raw(cfgs.join(", ")),
            ]));
        }
        if let Some(cnt) = btrfs.accessible_snapshot_count {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.snapper_snapshots")),
                    palette.muted_style(),
                ),
                Span::raw(tr_fmt(
                    lang,
                    "tui_m.btrfs_subvolumes_cnt",
                    &[
                        ("cnt", &cnt.to_string()),
                        ("subs", &btrfs.btrfs_subvolumes.len().to_string()),
                    ],
                )),
            ]));
        } else if btrfs.root_required_for_snapshots {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.snapper_snapshots")),
                    palette.muted_style(),
                ),
                Span::styled(
                    tr(lang, "tui_m.btrfs_root_required"),
                    Style::default().fg(palette.warning),
                ),
            ]));
        }
        if !btrfs.qgroups.is_empty() {
            lines.push(Line::from(Span::styled(
                format!(
                    "    • {} ({})",
                    tr(lang, "btrfs.qgroups_title"),
                    btrfs.qgroups.len()
                ),
                palette.muted_style(),
            )));
            for qg in btrfs.qgroups.iter().take(6) {
                let sub = qg.subvolume_path.as_deref().unwrap_or("-");
                lines.push(Line::from(format!(
                    "      {} rfer={} excl={} ({})",
                    qg.qgroupid,
                    format_bytes_for(lang, qg.rfer_bytes),
                    format_bytes_for(lang, qg.excl_bytes),
                    sub
                )));
            }
        }
        for hint in &btrfs.cli_hints {
            lines.push(Line::from(Span::styled(
                format!("    • {}: {hint}", tr(lang, "btrfs.root_hint")),
                palette.muted_style(),
            )));
        }
    }
    if let Some(ref zfs) = bd.zfs_audit {
        lines.push(Line::from(Span::styled(
            format!("  ▸ {}", tr(lang, "tui_m.space_lens.zfs_title")),
            Style::default().fg(palette.info),
        )));
        let comp = zfs
            .dataset
            .compressratio
            .map(|r| format!(" · {r:.2}x"))
            .unwrap_or_default();
        lines.push(Line::from(format!(
            "    • {} — used {} (data {}, snap {}, child {}){comp}",
            zfs.dataset.name,
            format_bytes_for(lang, zfs.dataset.used_bytes),
            format_bytes_for(lang, zfs.dataset.used_by_dataset_bytes),
            format_bytes_for(lang, zfs.dataset.used_by_snapshots_bytes),
            format_bytes_for(lang, zfs.dataset.used_by_children_bytes),
        )));
        if zfs.dataset.is_clone || zfs.clone_shared_bytes > 0 {
            lines.push(Line::from(format!(
                "    • clone origin={} · shared {}",
                zfs.dataset.origin.as_deref().unwrap_or("—"),
                format_bytes_for(lang, zfs.clone_shared_bytes),
            )));
        }
        if let Some(ref pool) = zfs.pool {
            let frag = pool
                .fragmentation_percent
                .map(|f| format!(" · frag {f}%"))
                .unwrap_or_default();
            lines.push(Line::from(format!(
                "    • pool {} [{}] alloc {} / {} (free {}){frag}",
                pool.name,
                pool.health,
                format_bytes_for(lang, pool.alloc_bytes),
                format_bytes_for(lang, pool.size_bytes),
                format_bytes_for(lang, pool.free_bytes),
            )));
        }
        if let Some(ref arc) = zfs.arc {
            lines.push(Line::from(format!(
                "    • {}",
                tr_fmt(
                    lang,
                    "tui_m.pools.arc_stats",
                    &[
                        ("hit", &format!("{:.1}", arc.hit_ratio_percent)),
                        ("size", &format_bytes_for(lang, arc.size_bytes)),
                    ],
                )
            )));
        }
        if !zfs.snapshot_names.is_empty() {
            lines.push(Line::from(Span::styled(
                format!(
                    "    • snapshots ({}): {}",
                    zfs.snapshot_names.len(),
                    zfs.snapshot_names
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                palette.muted_style(),
            )));
        }
    }
    if let Some(ref lvm) = bd.lvm_thin_audit {
        lines.push(Line::from(Span::styled(
            format!("  ▸ {}", tr(lang, "tui_m.space_lens.lvm_title")),
            Style::default().fg(if lvm.is_overcommitted {
                palette.warning
            } else {
                palette.info
            }),
        )));
        let pool_pct = lvm
            .pool_data_percent
            .map(|p| format!("{p:.1}%"))
            .unwrap_or_else(|| "—".to_string());
        let meta_pct = lvm
            .pool_metadata_percent
            .map(|p| format!("{p:.1}%"))
            .unwrap_or_else(|| "—".to_string());
        lines.push(Line::from(format!(
            "    • {}/{} (pool {}) — phys {} / virt {}",
            lvm.vg_name,
            lvm.lv_name,
            lvm.pool_name,
            format_bytes_for(lang, lvm.lv_physical_allocated_bytes),
            format_bytes_for(lang, lvm.lv_virtual_bytes),
        )));
        lines.push(Line::from(format!(
            "    • data {pool_pct} ({} / {}) · meta {meta_pct} · overcommit {:.2}x",
            format_bytes_for(lang, lvm.pool_data_allocated_bytes),
            format_bytes_for(lang, lvm.pool_physical_bytes),
            lvm.overcommit_ratio,
        )));
        if lvm.unmapped_or_snapshot_delta_bytes > 0 {
            lines.push(Line::from(Span::styled(
                format!(
                    "    • delta {}",
                    format_bytes_for(lang, lvm.unmapped_or_snapshot_delta_bytes)
                ),
                palette.muted_style(),
            )));
        }
    }
    if let Some(ref win) = bd.windows_accounting {
        lines.push(Line::from(Span::styled(
            format!("  ▸ {}", tr(lang, "tui_m.space_lens.win_title")),
            Style::default().fg(palette.info),
        )));
        let vss_max = win
            .vss_max_bytes
            .map(|b| format_bytes_for(lang, b))
            .unwrap_or_else(|| "—".to_string());
        lines.push(Line::from(format!(
            "    • {} · VSS used {} / alloc {} (max {vss_max})",
            win.filesystem,
            format_bytes_for(lang, win.vss_used_bytes),
            format_bytes_for(lang, win.vss_allocated_bytes),
        )));
        lines.push(Line::from(format!(
            "    • pagefile {} · hiberfil {} · swapfile {}",
            format_bytes_for(lang, win.pagefile_bytes),
            format_bytes_for(lang, win.hiberfil_bytes),
            format_bytes_for(lang, win.swapfile_bytes),
        )));
    }
}

pub(super) fn append_package_ownership_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "pkg_lens.title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("[P]", palette.muted_style()),
    ]));
    let Some(rep) = &state.package_ownership else {
        lines.push(Line::from(Span::styled(
            tr(lang, "pkg_lens.empty"),
            palette.muted_style(),
        )));
        return;
    };
    let mgr_label = rep.package_manager.as_deref().unwrap_or("—");
    lines.push(Line::from(tr_fmt(
        lang,
        "tui_m.pkg_lens_root_summary",
        &[
            ("root", &rep.root.display().to_string()),
            ("mgr", mgr_label),
            (
                "files",
                &tr_plural_args(
                    lang,
                    "tui_p.count_files",
                    usize::try_from(rep.total_files).unwrap_or(usize::MAX),
                    &[],
                ),
            ),
        ],
    )));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "pkg_lens.packaged")),
            palette.muted_style(),
        ),
        Span::styled(
            tr_fmt(
                lang,
                "tui_m.pkg_files_bytes",
                &[
                    (
                        "files",
                        &tr_plural_args(
                            lang,
                            "tui_p.count_files",
                            usize::try_from(rep.pkg_owned_files).unwrap_or(usize::MAX),
                            &[],
                        ),
                    ),
                    ("bytes", &format_bytes_for(lang, rep.pkg_owned_bytes)),
                ],
            ),
            Style::default().fg(palette.success),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "pkg_lens.unpackaged")),
            palette.muted_style(),
        ),
        Span::styled(
            tr_fmt(
                lang,
                "tui_m.pkg_files_bytes",
                &[
                    (
                        "files",
                        &tr_plural_args(
                            lang,
                            "tui_p.count_files",
                            usize::try_from(rep.unpackaged_files).unwrap_or(usize::MAX),
                            &[],
                        ),
                    ),
                    ("bytes", &format_bytes_for(lang, rep.unpackaged_bytes)),
                ],
            ),
            Style::default().fg(palette.warning),
        ),
    ]));
    for pkg in rep.top_packages.iter().take(4) {
        lines.push(Line::from(vec![
            Span::styled("    • ", Style::default().fg(palette.success)),
            Span::styled(
                format!("[{}] {} ", pkg.manager, pkg.package_name),
                Style::default().fg(palette.fg),
            ),
            Span::styled(
                format!(
                    "({} · {})",
                    pkg.file_count,
                    format_bytes_for(lang, pkg.total_bytes)
                ),
                palette.muted_style(),
            ),
        ]));
    }
    for entry in rep.top_unpackaged.iter().take(3) {
        lines.push(Line::from(vec![
            Span::styled("    • ", Style::default().fg(palette.warning)),
            Span::styled(
                format!("{} ", format_bytes_for(lang, entry.size_bytes)),
                Style::default().fg(palette.info),
            ),
            Span::raw(entry.path.display().to_string()),
        ]));
    }
    for note in &rep.notes {
        lines.push(Line::from(Span::styled(
            format!("  • {note}"),
            palette.muted_style(),
        )));
    }
}

pub(super) fn append_collector_basket_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "space_lens.basket_title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "({} • {})",
                tr_plural_args(lang, "tui_p.count_items", state.collector_basket.len(), &[]),
                format_bytes_for(lang, state.collector_basket.total_bytes())
            ),
            Style::default().fg(palette.accent),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        format!(
            "[a] {} · [B] {} · [X] {}",
            tr(lang, "space_lens.basket_add"),
            tr(lang, "space_lens.basket_execute"),
            tr(lang, "space_lens.basket_clear"),
        ),
        palette.muted_style(),
    )));
    if state.collector_basket.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(lang, "space_lens.basket_empty"),
            palette.muted_style(),
        )));
    } else {
        for item in state.collector_basket.items().iter().take(6) {
            lines.push(Line::from(vec![
                Span::styled("  • ", Style::default().fg(palette.accent)),
                Span::styled(
                    format!("{} ", format_bytes_for(lang, item.size_bytes)),
                    Style::default().fg(palette.warning),
                ),
                Span::raw(item.path.display().to_string()),
            ]));
        }
        if state.collector_basket.len() > 6 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  +{} {}",
                    state.collector_basket.len() - 6,
                    tr(lang, "tools.more_suffix")
                ),
                palette.muted_style(),
            )));
        }
    }
}

pub(super) fn format_signed_i128_bytes(lang: Language, bytes: i128) -> String {
    let sign = if bytes > 0 {
        "+"
    } else if bytes < 0 {
        "-"
    } else {
        ""
    };
    let abs = u64::try_from(bytes.unsigned_abs()).unwrap_or(u64::MAX);
    format!("{sign}{}", format_bytes_for(lang, abs))
}

pub(super) fn append_cloud_storage_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(cs) = &state.cloud_storage else {
        return;
    };
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        tr(state.language, "cloud.title"),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    if cs.providers.is_empty()
        && cs.total_hydrated_bytes == 0
        && cs.total_dataless_placeholders == 0
    {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cloud.empty"),
            palette.muted_style(),
        )));
        return;
    }
    lines.push(Line::from(vec![
        Span::styled("• ", Style::default().fg(palette.accent)),
        Span::styled(
            format!(
                "{} ({})",
                format_bytes_for(state.language, cs.total_hydrated_bytes),
                tr_plural_args(
                    state.language,
                    "tui_p.count_files",
                    usize::try_from(cs.total_hydrated_files).unwrap_or(usize::MAX),
                    &[]
                )
            ),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                " · {}",
                tr_plural_args(
                    state.language,
                    "tui_p.cloud_placeholders",
                    usize::try_from(cs.total_dataless_placeholders).unwrap_or(usize::MAX),
                    &[],
                )
            ),
            palette.muted_style(),
        ),
    ]));
    if cs.total_cache_bytes > 0 {
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                format!(
                    "{}: {}",
                    tr(state.language, "cloud.reclaim_local"),
                    format_bytes_for(state.language, cs.total_cache_bytes)
                ),
                palette.muted_style(),
            ),
        ]));
    }
}

pub(super) fn append_disk_snapshots_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({})",
            tr(state.language, "snapshot.list"),
            state.disk_snapshots.len()
        ),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        tr_fmt(
            state.language,
            "tui_m.disk_snap_actions",
            &[
                ("save", tr(state.language, "snapshot.save")),
                ("diff", tr(state.language, "snapshot.diff")),
                ("j_tag", if state.is_power_mode() { "/[J]" } else { "" }),
                ("export", tr(state.language, "snapshot.export_ncdu")),
            ],
        ),
        palette.muted_style(),
    )));

    if state.disk_snapshots.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(state.language, "snapshot.empty"),
            palette.muted_style(),
        )));
    } else {
        for (idx, snap) in state.disk_snapshots.iter().take(5).enumerate() {
            let ts = DateTime::<Utc>::from_timestamp_millis(snap.captured_at_ms)
                .map(|dt| format_datetime(state.language, dt))
                .unwrap_or_else(|| snap.captured_at_ms.to_string());
            let label = snap
                .label
                .as_deref()
                .filter(|l| !l.is_empty())
                .unwrap_or(&snap.id);
            let marker = if idx == state.disk_snapshot_selected {
                "▶ "
            } else {
                "• "
            };
            lines.push(Line::from(vec![
                Span::styled(marker, Style::default().fg(palette.accent)),
                Span::styled(
                    format!("{label} "),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{} ", format_bytes_for(state.language, snap.total_bytes)),
                    Style::default().fg(palette.warning),
                ),
                Span::styled(
                    format!("({ts} · {})", snap.root_path),
                    palette.muted_style(),
                ),
            ]));
        }
        if state.disk_snapshots.len() > 5 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  +{} {}",
                    state.disk_snapshots.len() - 5,
                    tr(state.language, "tools.more_suffix")
                ),
                palette.muted_style(),
            )));
        }
    }

    if let Some((path, written)) = &state.last_disk_snapshot_export {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "snapshot.export_ncdu")),
                palette.muted_style(),
            ),
            Span::styled(
                format!(
                    "{} ({})",
                    path.display(),
                    format_bytes_for(state.language, *written)
                ),
                Style::default().fg(palette.success),
            ),
        ]));
    }

    if let Some(diff) = &state.disk_snapshot_diff {
        lines.push(Line::from(""));
        let net_style = if diff.net_delta_bytes > 0 {
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD)
        } else if diff.net_delta_bytes < 0 {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "snapshot.diff")),
                palette.title_style(),
            ),
            Span::styled(
                format_signed_i128_bytes(state.language, diff.net_delta_bytes),
                net_style,
            ),
            Span::styled(
                format!(
                    " ({} -> {})",
                    format_bytes_for(state.language, diff.before_total_bytes),
                    format_bytes_for(state.language, diff.after_total_bytes)
                ),
                palette.muted_style(),
            ),
        ]));
        if !diff.top_grew.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("{}:", tr(state.language, "snapshot.grew")),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
            for delta in diff.top_grew.iter().take(5) {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            "  {} ",
                            format_signed_i128_bytes(state.language, delta.delta_bytes)
                        ),
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(delta.relative_path.clone()),
                ]));
            }
        }
        if !diff.top_shrunk.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("{}:", tr(state.language, "snapshot.shrunk")),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            )));
            for delta in diff.top_shrunk.iter().take(5) {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            "  {} ",
                            format_signed_i128_bytes(state.language, delta.delta_bytes)
                        ),
                        Style::default().fg(palette.success),
                    ),
                    Span::raw(delta.relative_path.clone()),
                ]));
            }
        }
    }
}

pub(super) fn render_hidden_insights_compact_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &ThemePalette,
) {
    let total_bytes: u64 = state
        .hidden_space_insights
        .iter()
        .fold(0u64, |acc, ins| acc.saturating_add(ins.size_bytes));
    let items_preview: Vec<String> = state
        .hidden_space_insights
        .iter()
        .take(2)
        .map(|ins| {
            format!(
                "{} ({})",
                ins.label,
                format_bytes_for(state.language, ins.size_bytes)
            )
        })
        .collect();
    let extra = if state.hidden_space_insights.len() > 2 {
        format!(" +{}", state.hidden_space_insights.len() - 2)
    } else {
        String::new()
    };
    let line = Line::from(vec![
        Span::styled(
            format!(" {} ", tr(state.language, "disk.hidden_insights_title")),
            palette.pill_secondary_style(),
        ),
        Span::styled(
            format!(
                " {} · {}: {}{}",
                state.hidden_space_insights.len(),
                format_bytes_for(state.language, total_bytes),
                items_preview.join(", "),
                extra,
            ),
            palette.muted_style(),
        ),
    ]);
    frame.render_widget(Paragraph::new(line).style(palette.surface_style()), area);
}

pub(super) fn append_hidden_space_insights_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    if state.hidden_space_insights.is_empty() {
        return;
    }
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    let total_bytes: u64 = state
        .hidden_space_insights
        .iter()
        .fold(0u64, |acc, ins| acc.saturating_add(ins.size_bytes));
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({} · {})",
            tr(state.language, "disk.hidden_insights_title"),
            state.hidden_space_insights.len(),
            format_bytes_for(state.language, total_bytes),
        ),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    for insight in &state.hidden_space_insights {
        lines.push(Line::from(vec![
            Span::styled("• ", Style::default().fg(palette.accent)),
            Span::styled(
                insight.label.clone(),
                Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  {}", format_bytes_for(state.language, insight.size_bytes)),
                Style::default().fg(palette.warning),
            ),
        ]));
        if !insight.hint.is_empty() {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(insight.hint.clone(), palette.muted_style()),
            ]));
        }
    }
}

pub(super) fn format_threshold_label(mb: u64) -> String {
    if mb >= 1024 && mb.is_multiple_of(1024) {
        format!("{} GiB", mb / 1024)
    } else {
        format!("{mb} MiB")
    }
}

pub(super) fn render_large_old(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_split_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_large_inspector(frame, area, state, true);
        return;
    }

    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(area);
        render_large_master(frame, cols[0], state);
        render_large_inspector(frame, cols[1], state, false);
    } else {
        render_large_master(frame, area, state);
    }
}

pub(super) fn render_large_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let threshold_str = format_threshold_label(state.large_threshold_mb());
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.large_files.len();

    let (sel_count, sel_bytes, cloud_sel_count) = {
        let mut c = 0usize;
        let mut b = 0u64;
        let mut cloud_c = 0usize;
        for entry in &state.large_files {
            if state.selected_large_paths.contains(&entry.path) {
                c += 1;
                b = b.saturating_add(entry.local_bytes());
                if entry.is_cloud_placeholder {
                    cloud_c += 1;
                }
            }
        }
        (c, b, cloud_c)
    };

    let filtered = state.filtered_large_files();
    let row_count = filtered.len();
    let max_size = filtered
        .iter()
        .map(|e| e.local_bytes())
        .max()
        .unwrap_or(1)
        .max(1);
    drop(filtered);

    let bar_w = if area.width >= 76 { 8 } else { 5 };

    let cloud_pill = if cloud_sel_count > 0 {
        format!(
            " ({})",
            tr_fmt(
                state.language,
                "gui.disk.cloud_selected_pill",
                &[("count", &cloud_sel_count.to_string())],
            )
        )
    } else {
        String::new()
    };
    let title = format!(
        " {} (>= {threshold_str}) ({row_count}) · {}: {sel_count} ({}){cloud_pill} ",
        tr(state.language, "disk.large_old"),
        tr(state.language, "cleaner.selected"),
        format_bytes_for(state.language, sel_bytes),
    );
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let table_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_large_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.large_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            table_area,
        );
        return;
    }

    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_large_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let guard = SafetyGuard::new(&state.paths, state.profile.privilege);
    let filtered = state.filtered_large_files();
    let rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
        .map(|entry| {
            let is_sel = state.selected_large_paths.contains(&entry.path);
            let is_protected = guard.is_protected_path(&entry.path);
            let check_cell = Cell::from(Line::from(checkbox_span_with(
                is_sel,
                false,
                state.icon_set,
                &palette,
            )));
            let age_style = if entry.age_days >= 90 {
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD)
            } else if entry.age_days >= 30 {
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD)
            } else {
                palette.muted_style()
            };
            let (cat_tag, cat_color) =
                format_large_file_badge(&entry.path, state.language, &palette);
            let local = entry.local_bytes();
            let bucket_tag = format_size_bucket_tag(if entry.is_cloud_placeholder {
                entry.size_bytes
            } else {
                local
            });
            let ratio = (local as f64 / max_size as f64).clamp(0.0, 1.0);
            let bar = fractional_bar(ratio, bar_w, state.icon_set);
            let mut path_spans = vec![
                Span::styled(format!("[{cat_tag}] "), Style::default().fg(cat_color)),
                Span::styled(format!("[{bucket_tag}] "), palette.muted_style()),
            ];
            if entry.is_cloud_placeholder {
                let cloud_sz = tr_fmt(
                    state.language,
                    "gui.disk.cloud_size_suffix",
                    &[("size", &format_bytes_for(state.language, entry.size_bytes))],
                );
                path_spans.push(Span::styled(
                    format!(
                        "[{} · {cloud_sz}] ",
                        tr(state.language, "tui_m.disk_cloud_lbl")
                    ),
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            if is_protected {
                path_spans.push(Span::styled(
                    format!("[{}] ", tr(state.language, "gui.disk.protected_badge")),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            path_spans.push(Span::raw(entry.path.display().to_string()));
            let path_line = Line::from(path_spans);
            let size_cell = if entry.is_cloud_placeholder {
                Cell::from(Span::styled(
                    format!(
                        "{:>9}",
                        tr(state.language, "gui.disk.cloud_only_local_zero")
                    ),
                    Style::default().fg(palette.info),
                ))
            } else {
                Cell::from(format!("{:>9}", format_bytes_for(state.language, local)))
            };
            Row::new(vec![
                check_cell,
                size_cell,
                Cell::from(Span::styled(bar, Style::default().fg(palette.accent))),
                Cell::from(Span::styled(format!("{:>4}d", entry.age_days), age_style)),
                Cell::from(path_line),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(filtered);

    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length((bar_w + 1) as u16),
            Constraint::Length(6),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(vec![
            "",
            tr(state.language, "cleaner.size"),
            "",
            tr(state.language, "disk.age_days"),
            tr(state.language, "cleaner.path"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.disk_large_table_state,
    );
}

pub(super) fn render_large_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let is_focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if is_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(state.language, "disk.large_old"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(state.language, "cleaner.preview_title"))
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let entries = state.filtered_large_files();
    let Some(entry) = entries
        .get(state.disk_selected.min(entries.len().saturating_sub(1)))
        .copied()
    else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.large_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let age_color = if entry.age_days >= 90 {
        palette.danger
    } else if entry.age_days >= 30 {
        palette.warning
    } else {
        palette.fg_muted
    };

    let (cat_tag, cat_color) = format_large_file_badge(&entry.path, state.language, &palette);
    let bucket_tag = format_size_bucket_tag(entry.size_bytes);
    let type_lbl = tr(state.language, "cleaner.category");

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.path")),
                palette.muted_style(),
            ),
            Span::raw(entry.path.display().to_string()),
        ]),
        Line::from(vec![
            Span::styled(format!("{type_lbl}: "), palette.muted_style()),
            Span::styled(
                format!("[{cat_tag}] "),
                Style::default().fg(cat_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("[{bucket_tag}]"), palette.muted_style()),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "disk.exact_size")),
                palette.muted_style(),
            ),
            Span::styled(
                if entry.is_cloud_placeholder {
                    let cloud_sz = tr_fmt(
                        state.language,
                        "gui.disk.cloud_size_suffix",
                        &[("size", &format_bytes_for(state.language, entry.size_bytes))],
                    );
                    format!(
                        "{} · {cloud_sz}",
                        tr(state.language, "gui.disk.cloud_only_local_zero")
                    )
                } else {
                    format!(
                        "{} ({} B)",
                        format_bytes_for(state.language, entry.local_bytes()),
                        format_number(state.language, entry.local_bytes())
                    )
                },
                Style::default()
                    .fg(if entry.is_cloud_placeholder {
                        palette.info
                    } else {
                        palette.warning
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "disk.age_days")),
                palette.muted_style(),
            ),
            Span::styled(
                tr_fmt(
                    state.language,
                    "tui_m.days_short",
                    &[("days", &entry.age_days.to_string())],
                ),
                Style::default().fg(age_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "disk.modified")),
                palette.muted_style(),
            ),
            Span::raw(format_datetime(state.language, entry.modified_at)),
        ]),
    ];
    if let Some(provider) = &entry.cloud_provider {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "tui_m.disk_cloud_lbl")),
                palette.muted_style(),
            ),
            Span::styled(provider.clone(), Style::default().fg(palette.info)),
        ]));
    }
    lines.extend([
        Line::from(""),
        Line::from(Span::styled(
            tr(state.language, "disk.trash_safety_note"),
            Style::default().fg(palette.success),
        )),
    ]);

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn basket_status_badge(
    status: BasketPathStatus,
    palette: &ThemePalette,
) -> Option<(String, Style)> {
    match status {
        BasketPathStatus::Unstaged => None,
        BasketPathStatus::StagedDirect => Some(("[✓]".to_string(), palette.pill_accent_style())),
        BasketPathStatus::CoveredByAncestor => {
            Some(("[↑]".to_string(), Style::default().fg(palette.info)))
        }
        BasketPathStatus::ContainsStagedDescendants(n) => {
            Some((format!("[+{n}]"), Style::default().fg(palette.warning)))
        }
    }
}

pub(super) fn format_large_file_badge(
    path: &std::path::Path,
    lang: Language,
    palette: &ThemePalette,
) -> (&'static str, Color) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "flv"
    ) {
        return (tr(lang, "gui.disk.video"), palette.accent);
    }
    if matches!(
        ext.as_str(),
        "iso" | "dmg" | "img" | "vhd" | "vhdx" | "qcow2" | "vmdk"
    ) {
        return (tr(lang, "tui_m.disk_cat_disk_image"), palette.warning);
    }
    if matches!(
        ext.as_str(),
        "gguf" | "onnx" | "safetensors" | "pt" | "pth" | "bin" | "parquet" | "sqlite" | "db"
    ) {
        return (tr(lang, "gui.disk.model_data"), palette.accent_secondary);
    }
    match classify_file_visual_category(path) {
        FileVisualCategory::Media => (tr(lang, "gui.disk.media"), palette.accent),
        FileVisualCategory::Archive => (tr(lang, "tui_m.disk_cat_archive"), palette.warning),
        FileVisualCategory::Code => (tr(lang, "gui.disk.code"), palette.info),
        FileVisualCategory::Document => (tr(lang, "gui.disk.docs"), palette.success),
        FileVisualCategory::AppOrBinary => (tr(lang, "gui.disk.app_bin"), palette.accent_secondary),
        FileVisualCategory::SystemOrCache => (tr(lang, "tui_m.remnant_cache"), palette.danger),
        FileVisualCategory::Other => (tr(lang, "dev.eco.other"), palette.fg_muted),
    }
}

pub(super) fn format_size_bucket_tag(size_bytes: u64) -> &'static str {
    const MIB: u64 = 1024 * 1024;
    if size_bytes >= 1024 * MIB {
        ">=1G"
    } else if size_bytes >= 500 * MIB {
        ">=500M"
    } else if size_bytes >= 100 * MIB {
        ">=100M"
    } else {
        ">=50M"
    }
}
