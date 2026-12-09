use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::safety::build_custom_disk_hook_argv;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{DiskArgs, DiskSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, write_json};

#[derive(Debug, Clone, Serialize)]
struct DiskHookDryRunOutput {
    dry_run: bool,
    hook_id: String,
    label: String,
    target_path: PathBuf,
    program: String,
    args: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DiskHookCompletedOutput {
    dry_run: bool,
    hook_id: String,
    target_path: PathBuf,
    exit_code: i32,
    stdout: String,
    stderr: String,
    truncated: bool,
}

/// Dispatches `broomie disk hook <NAME> [TARGET]`.
pub async fn run_disk(
    args: DiskArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        DiskSubcommand::Hook {
            name,
            target,
            dry_run,
            yes,
        } => run_disk_hook(&name, target, dry_run, yes, json, backend, confirm, out).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_disk_hook(
    name: &str,
    target: Option<PathBuf>,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let target_path = match target {
        Some(p) => resolve_cwd_path(p)?,
        None => std::env::current_dir().into_diagnostic()?,
    };

    let cfg = backend.config();
    let needle = name.trim();
    let registered = cfg
        .custom_disk_hooks
        .iter()
        .find(|h| {
            h.id == needle
                || h.id.eq_ignore_ascii_case(needle)
                || h.label.eq_ignore_ascii_case(needle)
        })
        .cloned()
        .ok_or_else(|| {
            miette::Report::new(CliExitError::not_found(
                "disk_hook_not_found",
                cli_tr_fmt("cli.disk.hook_not_found", &[("needle", needle)]),
            ))
        })?;

    let (program, argv) = build_custom_disk_hook_argv(&registered.command_template, &target_path)
        .map_err(miette::Report::new)?;

    if dry_run {
        let preview = DiskHookDryRunOutput {
            dry_run: true,
            hook_id: registered.id,
            label: registered.label,
            target_path,
            program,
            args: argv,
        };
        if json {
            return write_json(out, &preview);
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.disk.dry_run_preview",
                &[
                    ("id", &preview.hook_id),
                    ("label", &preview.label),
                    ("program", &preview.program),
                    ("args", &preview.args.join(" ")),
                    ("target", &preview.target_path.display().to_string()),
                ],
            )
        )
        .into_diagnostic()?;
        return Ok(());
    }

    if !yes {
        let prompt = cli_tr_fmt(
            "cli.disk.run_prompt",
            &[
                ("id", &registered.id),
                ("program", &program),
                ("args", &argv.join(" ")),
                ("target", &target_path.display().to_string()),
            ],
        );
        if !confirm.confirm_action(&prompt, cli_tr("cli.disk.run_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.disk.run_aborted")).into());
        }
    }

    let events = run_command(
        backend,
        CoreCommand::RunCustomDiskHook {
            hook_id: registered.id,
            command_template: registered.command_template,
            target_path,
        },
    )
    .await?;

    let completed = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            } => Some(DiskHookCompletedOutput {
                dry_run: false,
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            }),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "CustomDiskHookCompleted")],
                )
            )
        })?;

    if json {
        write_json(out, &completed)?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.disk.completed_header",
                &[
                    ("id", &completed.hook_id),
                    ("target", &completed.target_path.display().to_string()),
                    ("exit", &completed.exit_code.to_string()),
                    ("truncated", &completed.truncated.to_string()),
                ],
            )
        )
        .into_diagnostic()?;
        if !completed.stdout.trim().is_empty() {
            writeln!(out, "{}", completed.stdout.trim_end()).into_diagnostic()?;
        }
        if !completed.stderr.trim().is_empty() {
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.disk.stderr_line",
                    &[("text", completed.stderr.trim_end())]
                )
            )
            .into_diagnostic()?;
        }
    }

    if completed.exit_code != 0 {
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.disk.non_zero_exit",
                &[
                    ("id", &completed.hook_id),
                    ("code", &completed.exit_code.to_string()),
                ],
            )
        ));
    }
    Ok(())
}
