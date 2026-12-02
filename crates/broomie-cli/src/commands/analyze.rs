use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    DiskTreeNode, DuplicateReport, HiddenSpaceInsight, HygieneScanReport, LargeFileEntry,
    LargeOldFilter,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{AnalyzeArgs, DupesArgs};
use crate::commands::run_command;
use crate::output::{format_bytes, truncate, write_json};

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
    pub min_size_bytes: u64,
    pub duplicates: DuplicateReport,
    pub hygiene: HygieneScanReport,
}

fn resolve_target_path(path: Option<PathBuf>) -> PathBuf {
    path.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

pub async fn run_analyze(
    args: AnalyzeArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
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

pub async fn run_dupes(
    args: DupesArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let root = resolve_target_path(args.path);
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

    let output = DupesOutput {
        root,
        min_size_bytes: args.min_size,
        duplicates,
        hygiene,
    };

    if args.json {
        return write_json(out, &output);
    }

    write_dupes_human(out, &output, args.empty, args.broken_symlinks)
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
                "{:>12}  {:<24}  {}",
                format_bytes(insight.size_bytes),
                truncate(&insight.label, 24),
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
    show_broken: bool,
) -> miette::Result<()> {
    let dup = &output.duplicates;
    writeln!(
        out,
        "Duplicate Scan: {} (min-size: {}, scanned: {} files, groups: {}, wasted: {})",
        output.root.display(),
        format_bytes(output.min_size_bytes),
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
            output.hygiene.empty_dirs.len()
        )
        .into_diagnostic()?;
        if output.hygiene.empty_dirs.is_empty() {
            writeln!(out, "(none)").into_diagnostic()?;
        } else {
            for dir in &output.hygiene.empty_dirs {
                writeln!(out, "  - {}", dir.display()).into_diagnostic()?;
            }
        }
    }

    if show_broken {
        writeln!(
            out,
            "\n== Broken Symlinks ({}) ==",
            output.hygiene.broken_symlinks.len()
        )
        .into_diagnostic()?;
        if output.hygiene.broken_symlinks.is_empty() {
            writeln!(out, "(none)").into_diagnostic()?;
        } else {
            for link in &output.hygiene.broken_symlinks {
                writeln!(out, "  - {}", link.display()).into_diagnostic()?;
            }
        }
    }

    Ok(())
}
