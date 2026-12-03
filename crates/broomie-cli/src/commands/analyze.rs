use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    BrokenFilesReport, DiskTreeNode, DuplicateReport, HiddenSpaceInsight, HygieneScanReport,
    LargeFileEntry, LargeOldFilter, MediaDuplicateReport, MediaItem, MediaKind,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{AnalyzeArgs, DupesArgs};
use crate::commands::daemon::submit_detached_job;
use crate::commands::run_command;
use crate::output::{format_bytes, pad_display, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeOutput {
    pub root: PathBuf,
    pub disk_tree: DiskTreeNode,
    pub large_files: Vec<LargeFileEntry>,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DupesOutput {
    pub root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<DuplicateReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hygiene: Option<HygieneScanReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_duplicates: Option<MediaDuplicateReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broken_files: Option<BrokenFilesReport>,
}

fn resolve_target_path(path: Option<PathBuf>) -> PathBuf {
    path.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

pub async fn run_analyze_detached(
    args: AnalyzeArgs,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let root = resolve_target_path(args.path);
    let label = format!("analyze {}", root.display());
    let cmd = CoreCommand::ScanDisk {
        root,
        max_depth: Some(3),
    };
    submit_detached_job(standalone, label, cmd, args.json, out).await
}

pub async fn run_analyze(
    args: AnalyzeArgs,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.detach {
        return run_analyze_detached(args, standalone, out).await;
    }

    let root = resolve_target_path(args.path);

    let disk_events = run_command(
        backend,
        CoreCommand::ScanDisk {
            root: root.clone(),
            max_depth: Some(3),
        },
    )
    .await?;
    let disk_tree = disk_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiskTreeReady(tree) => Some(tree),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit DiskTreeReady event"))?;

    let large_events = run_command(
        backend,
        CoreCommand::FindLargeOld {
            root: root.clone(),
            filter: LargeOldFilter {
                min_size_bytes: args.large,
                min_age_days: args.age_days,
                top: args.top,
            },
        },
    )
    .await?;
    let large_files = large_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LargeOldReady(entries) => Some(entries),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit LargeOldReady event"))?;

    let insights_events = run_command(backend, CoreCommand::ListHiddenSpaceInsights).await?;
    let hidden_space_insights = insights_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HiddenSpaceInsightsReady(insights) => Some(insights),
            _ => None,
        })
        .ok_or_else(|| miette!("backend did not emit HiddenSpaceInsightsReady event"))?;

    let output = AnalyzeOutput {
        root,
        disk_tree,
        large_files,
        hidden_space_insights,
    };

    if args.json {
        return write_json(out, &output);
    }

    write_analyze_human(out, &output, args.top, args.large)
}

pub async fn run_dupes_detached(
    args: DupesArgs,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let root = resolve_target_path(args.path);
    let run_media = args.media;
    let run_broken = args.broken_files || args.bad_extensions;
    let run_exact = (!run_media && !run_broken) || args.empty || args.broken_symlinks;

    let mode_count = usize::from(run_exact) + usize::from(run_media) + usize::from(run_broken);
    if mode_count > 1 {
        return Err(miette!(
            "--detach supports one scan mode per job (use exact/hygiene, --media, or --broken-files/--bad-extensions separately)"
        ));
    }

    let (label, cmd) = if run_media {
        (
            format!("dupes --media {}", root.display()),
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance: args.max_distance.unwrap_or(6),
                include_video: args.include_video,
            },
        )
    } else if run_broken {
        (
            format!("dupes --broken-files {}", root.display()),
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions: args.bad_extensions,
            },
        )
    } else {
        (
            format!("dupes {}", root.display()),
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes: args.min_size,
                include_empty_broken: args.empty || args.broken_symlinks,
            },
        )
    };
    submit_detached_job(standalone, label, cmd, args.json, out).await
}

pub async fn run_dupes(
    args: DupesArgs,
    backend: &Arc<dyn CoreBackend>,
    standalone: bool,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.detach {
        return run_dupes_detached(args, standalone, out).await;
    }

    let root = resolve_target_path(args.path);
    let run_media = args.media;
    let run_broken = args.broken_files || args.bad_extensions;
    let run_exact = (!run_media && !run_broken) || args.empty || args.broken_symlinks;

    let (min_size_bytes, duplicates, hygiene) = if run_exact {
        let include_empty_broken = args.empty || args.broken_symlinks;
        let events = run_command(
            backend,
            CoreCommand::FindDuplicates {
                root: root.clone(),
                min_size_bytes: args.min_size,
                include_empty_broken,
            },
        )
        .await?;

        let (duplicates, mut hygiene) = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DuplicatesReady {
                    duplicates,
                    hygiene,
                } => Some((duplicates, hygiene)),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit DuplicatesReady event"))?;

        if !args.empty {
            hygiene.empty_dirs.clear();
        }
        if !args.broken_symlinks {
            hygiene.broken_symlinks.clear();
        }

        (Some(args.min_size), Some(duplicates), Some(hygiene))
    } else {
        (None, None, None)
    };

    let media_duplicates = if run_media {
        let events = run_command(
            backend,
            CoreCommand::FindMediaDuplicates {
                root: root.clone(),
                max_hamming_distance: args.max_distance.unwrap_or(6),
                include_video: args.include_video,
            },
        )
        .await?;

        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::MediaDuplicatesReady(report) => Some(report),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit MediaDuplicatesReady event"))?;
        Some(report)
    } else {
        None
    };

    let broken_files = if run_broken {
        let events = run_command(
            backend,
            CoreCommand::ScanBrokenFiles {
                root: root.clone(),
                check_bad_extensions: args.bad_extensions,
            },
        )
        .await?;

        let report = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::BrokenFilesReady(report) => Some(report),
                _ => None,
            })
            .ok_or_else(|| miette!("backend did not emit BrokenFilesReady event"))?;
        Some(report)
    } else {
        None
    };

    let output = DupesOutput {
        root,
        min_size_bytes,
        duplicates,
        hygiene,
        media_duplicates,
        broken_files,
    };

    if args.json {
        return write_json(out, &output);
    }

    write_dupes_human(
        out,
        &output,
        args.empty,
        args.broken_symlinks,
        args.broken_files,
        args.bad_extensions,
    )
}

fn write_analyze_human(
    out: &mut dyn Write,
    output: &AnalyzeOutput,
    top: usize,
    large_threshold: u64,
) -> miette::Result<()> {
    let tree = &output.disk_tree;
    writeln!(
        out,
        "Disk Analysis: {} (total: {}, apparent: {}, files: {}, dirs: {})",
        output.root.display(),
        format_bytes(tree.size_bytes),
        format_bytes(tree.apparent_bytes),
        tree.file_count,
        tree.dir_count
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(out, "== Top Entries (limit {top}) ==").into_diagnostic()?;
    if tree.children.is_empty() {
        writeln!(out, "(no child entries)").into_diagnostic()?;
    } else {
        writeln!(out, "{:>12}  {:<5}  {:>8}  PATH", "SIZE", "TYPE", "FILES").into_diagnostic()?;
        for child in tree.children.iter().take(top) {
            let kind = if child.is_dir { "dir" } else { "file" };
            writeln!(
                out,
                "{:>12}  {:<5}  {:>8}  {}",
                format_bytes(child.size_bytes),
                kind,
                child.file_count,
                child.path.display()
            )
            .into_diagnostic()?;
        }
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "== Large Files (>= {}) ==",
        format_bytes(large_threshold)
    )
    .into_diagnostic()?;
    if output.large_files.is_empty() {
        writeln!(out, "(no matching large files found)").into_diagnostic()?;
    } else {
        writeln!(out, "{:>12}  {:>8}  PATH", "SIZE", "AGE").into_diagnostic()?;
        for entry in &output.large_files {
            writeln!(
                out,
                "{:>12}  {:>7}d  {}",
                format_bytes(entry.size_bytes),
                entry.age_days,
                entry.path.display()
            )
            .into_diagnostic()?;
        }
    }

    if !output.hidden_space_insights.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Hidden Space Insights ==").into_diagnostic()?;
        writeln!(out, "{:>12}  {:<24}  PATH", "SIZE", "INSIGHT").into_diagnostic()?;
        for insight in &output.hidden_space_insights {
            writeln!(
                out,
                "{:>12}  {}  {}",
                format_bytes(insight.size_bytes),
                pad_display(&insight.label, 24),
                insight.path.display()
            )
            .into_diagnostic()?;
            writeln!(out, "              Hint: {}", insight.hint).into_diagnostic()?;
        }
    }

    Ok(())
}

fn write_dupes_human(
    out: &mut dyn Write,
    output: &DupesOutput,
    show_empty: bool,
    show_broken_symlinks: bool,
    show_broken_files: bool,
    show_bad_extensions: bool,
) -> miette::Result<()> {
    let mut wrote_section = false;

    if let (Some(dup), Some(hygiene), Some(min_size_bytes)) =
        (&output.duplicates, &output.hygiene, output.min_size_bytes)
    {
        wrote_section = true;
        writeln!(
            out,
            "Duplicate Scan: {} (min-size: {}, scanned: {} files, groups: {}, wasted: {})",
            output.root.display(),
            format_bytes(min_size_bytes),
            dup.scanned_files,
            dup.groups.len(),
            format_bytes(dup.total_wasted_bytes)
        )
        .into_diagnostic()?;

        if dup.groups.is_empty() {
            writeln!(out, "(no duplicate files found)").into_diagnostic()?;
        } else {
            for (idx, group) in dup.groups.iter().enumerate() {
                let short_hash: String = group.hash_hex.chars().take(12).collect();
                writeln!(
                    out,
                    "\nGroup #{idx} [blake3:{short_hash}] size={} wasted={} ({} files):",
                    format_bytes(group.file_size),
                    format_bytes(group.wasted_bytes),
                    group.paths.len()
                )
                .into_diagnostic()?;
                for p in &group.paths {
                    writeln!(out, "  - {}", p.display()).into_diagnostic()?;
                }
            }
        }

        if show_empty {
            writeln!(
                out,
                "\n== Empty Directories ({}) ==",
                hygiene.empty_dirs.len()
            )
            .into_diagnostic()?;
            if hygiene.empty_dirs.is_empty() {
                writeln!(out, "(none)").into_diagnostic()?;
            } else {
                for dir in &hygiene.empty_dirs {
                    writeln!(out, "  - {}", dir.display()).into_diagnostic()?;
                }
            }
        }

        if show_broken_symlinks {
            writeln!(
                out,
                "\n== Broken Symlinks ({}) ==",
                hygiene.broken_symlinks.len()
            )
            .into_diagnostic()?;
            if hygiene.broken_symlinks.is_empty() {
                writeln!(out, "(none)").into_diagnostic()?;
            } else {
                for link in &hygiene.broken_symlinks {
                    writeln!(out, "  - {}", link.display()).into_diagnostic()?;
                }
            }
        }
    }

    if let Some(media) = &output.media_duplicates {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        wrote_section = true;
        write_media_dupes_human(out, &output.root, media)?;
    }

    if let Some(broken) = &output.broken_files {
        if wrote_section {
            writeln!(out).into_diagnostic()?;
        }
        write_broken_files_human(
            out,
            &output.root,
            broken,
            show_broken_files,
            show_bad_extensions,
        )?;
    }

    Ok(())
}

fn media_kind_label(kind: MediaKind) -> &'static str {
    match kind {
        MediaKind::Image => "image",
        MediaKind::Audio => "audio",
        MediaKind::Video => "video",
    }
}

fn format_media_item_meta(item: &MediaItem) -> String {
    let mut parts = vec![format_bytes(item.size_bytes)];
    if let (Some(w), Some(h)) = (item.width, item.height) {
        parts.push(format!("{w}x{h}"));
    }
    if item.is_lossless {
        parts.push("lossless".to_string());
    }
    if let Some(kbps) = item.bitrate {
        parts.push(format!("{kbps} kbps"));
    }
    if let Some(ms) = item.duration_ms {
        parts.push(format!("{:.1}s", ms as f64 / 1000.0));
    }
    parts.join(", ")
}

pub(crate) fn write_media_dupes_human(
    out: &mut dyn Write,
    root: &std::path::Path,
    report: &MediaDuplicateReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Media Duplicate Scan: {} (images: {}, audio: {}, video: {}, cache_hits: {}, groups: {}, wasted: {})",
        root.display(),
        report.scanned_images,
        report.scanned_audio,
        report.scanned_video,
        report.cache_hits,
        report.groups.len(),
        format_bytes(report.total_wasted_bytes)
    )
    .into_diagnostic()?;

    if report.video_skipped_no_ffmpeg {
        writeln!(
            out,
            "  Hint: video scanning was skipped because `ffmpeg` was not found in PATH."
        )
        .into_diagnostic()?;
    }

    if report.groups.is_empty() {
        writeln!(out, "(no media duplicate groups found)").into_diagnostic()?;
        return Ok(());
    }

    for (idx, group) in report.groups.iter().enumerate() {
        writeln!(
            out,
            "\nGroup #{idx} [{}] key={} distance={} wasted={} ({} items):",
            media_kind_label(group.kind),
            group.group_key,
            group.max_hamming_distance,
            format_bytes(group.wasted_bytes),
            group.items.len()
        )
        .into_diagnostic()?;
        for item in &group.items {
            let badge = if item.is_recommended_keep {
                "[Keep] "
            } else {
                ""
            };
            let meta = format_media_item_meta(item);
            writeln!(out, "  - {badge}{} ({meta})", item.path.display()).into_diagnostic()?;
        }
    }

    Ok(())
}

pub(crate) fn write_broken_files_human(
    out: &mut dyn Write,
    root: &std::path::Path,
    report: &BrokenFilesReport,
    show_broken_files: bool,
    show_bad_extensions: bool,
) -> miette::Result<()> {
    writeln!(
        out,
        "Broken & Mismatched Files Scan: {} (scanned: {} files, broken: {}, mismatched: {})",
        root.display(),
        report.scanned_files,
        report.broken_files.len(),
        report.bad_extensions.len()
    )
    .into_diagnostic()?;

    if show_broken_files || !report.broken_files.is_empty() {
        writeln!(out, "\n== Broken Files ({}) ==", report.broken_files.len()).into_diagnostic()?;
        if report.broken_files.is_empty() {
            writeln!(out, "(none)").into_diagnostic()?;
        } else {
            for entry in &report.broken_files {
                writeln!(
                    out,
                    "  - [{}] {:>10}  {} ({})",
                    entry.format,
                    format_bytes(entry.size_bytes),
                    entry.path.display(),
                    entry.reason
                )
                .into_diagnostic()?;
            }
        }
    }

    if show_bad_extensions || !report.bad_extensions.is_empty() {
        writeln!(
            out,
            "\n== Mismatched Extensions ({}) ==",
            report.bad_extensions.len()
        )
        .into_diagnostic()?;
        if report.bad_extensions.is_empty() {
            writeln!(out, "(none)").into_diagnostic()?;
        } else {
            for entry in &report.bad_extensions {
                writeln!(
                    out,
                    "  - {} -> {} ({})  {:>10}  {}",
                    entry.current_extension,
                    entry.detected_extension,
                    entry.detected_mime,
                    format_bytes(entry.size_bytes),
                    entry.path.display()
                )
                .into_diagnostic()?;
            }
        }
    }

    Ok(())
}
