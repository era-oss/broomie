use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::CoreBackend;
use miette::IntoDiagnostic;
use serde::Serialize;

use crate::cli::{SkillArgs, SkillHarnessArg, SkillSubcommand};
use crate::commands::resolve_cwd_path;
use crate::commands::scan_clean::write_file_atomic;
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, format_bytes, format_number, write_json};

/// Embedded cross-harness Agent Skill (`skills/broomie/SKILL.md`).
pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../../skills/broomie/SKILL.md");

#[derive(Debug, Clone, Serialize)]
struct SkillInstallEntry {
    harness: String,
    path: PathBuf,
    status: String,
}

#[derive(Debug, Clone, Serialize)]
struct SkillInstallOutput {
    dry_run: bool,
    bytes: usize,
    targets: Vec<SkillInstallEntry>,
}

fn ensure_no_symlink(path: &Path) -> miette::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(CliExitError::usage(
            "symlink_refused",
            cli_tr_fmt(
                "cli.skill.symlink_refused",
                &[("path", &path.display().to_string())],
            ),
        )
        .into());
    }
    Ok(())
}

fn harness_destinations(home: &Path, harness: SkillHarnessArg) -> Vec<(&'static str, PathBuf)> {
    let all = [
        ("claude", home.join(".claude/skills/broomie/SKILL.md")),
        ("codex", home.join(".codex/skills/broomie/SKILL.md")),
        ("cursor", home.join(".cursor/skills/broomie/SKILL.md")),
        (
            "antigravity",
            home.join(".gemini/antigravity/skills/broomie/SKILL.md"),
        ),
    ];
    match harness {
        SkillHarnessArg::Claude => vec![all[0].clone()],
        SkillHarnessArg::Codex => vec![all[1].clone()],
        SkillHarnessArg::Cursor => vec![all[2].clone()],
        SkillHarnessArg::Antigravity => vec![all[3].clone()],
        SkillHarnessArg::All => all.into_iter().collect(),
    }
}

/// Dispatches `broomie skill install [--harness ...] [--dir PATH] [--dry-run]`.
pub async fn run_skill(
    args: SkillArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        SkillSubcommand::Install {
            harness,
            dir,
            dry_run,
        } => run_skill_install(harness, dir, dry_run, json, backend, out),
    }
}

fn run_skill_install(
    harness: Option<SkillHarnessArg>,
    dir: Option<PathBuf>,
    dry_run: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let destinations: Vec<(String, PathBuf)> = if let Some(custom_dir) = dir {
        let resolved = resolve_cwd_path(custom_dir)?;
        let dest = if resolved.file_name().is_some_and(|n| n == "broomie") {
            resolved.join("SKILL.md")
        } else {
            resolved.join("broomie").join("SKILL.md")
        };
        vec![("custom".to_string(), dest)]
    } else {
        let home = backend.paths().home;
        harness_destinations(&home, harness.unwrap_or(SkillHarnessArg::All))
            .into_iter()
            .map(|(h, p)| (h.to_string(), p))
            .collect()
    };

    let bytes = EMBEDDED_SKILL_MD.len();
    let mut targets = Vec::with_capacity(destinations.len());

    for (harness_id, dest_path) in destinations {
        if let Some(parent) = dest_path.parent() {
            ensure_no_symlink(parent)?;
        }
        ensure_no_symlink(&dest_path)?;

        let status = if dry_run {
            "would_install".to_string()
        } else {
            write_file_atomic(&dest_path, EMBEDDED_SKILL_MD.as_bytes())?;
            "installed".to_string()
        };
        targets.push(SkillInstallEntry {
            harness: harness_id,
            path: dest_path,
            status,
        });
    }

    let payload = SkillInstallOutput {
        dry_run,
        bytes,
        targets,
    };

    if json {
        return write_json(out, &payload);
    }

    let mode_tag = if dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.skill.install_header",
            &[
                ("mode_tag", mode_tag),
                ("count", &format_number(payload.targets.len())),
                ("bytes", &format_bytes(payload.bytes as u64)),
            ],
        )
    )
    .into_diagnostic()?;
    for entry in &payload.targets {
        let status_label = if entry.status == "would_install" {
            cli_tr("cli.skill.status_dry_run")
        } else {
            cli_tr("cli.skill.status_installed")
        };
        writeln!(
            out,
            "  [{}] {}: {}",
            status_label,
            entry.harness,
            entry.path.display()
        )
        .into_diagnostic()?;
    }
    Ok(())
}
