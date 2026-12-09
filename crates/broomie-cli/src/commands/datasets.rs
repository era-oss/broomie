use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DatasetPackKind, DatasetStatusEntry};
use miette::{IntoDiagnostic, miette};

use crate::cli::{DatasetPackKindArg, DatasetsArgs, DatasetsSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, format_bytes, format_number, pad_display, write_json,
};

impl From<DatasetPackKindArg> for DatasetPackKind {
    fn from(value: DatasetPackKindArg) -> Self {
        match value {
            DatasetPackKindArg::GeoipCountryMmdb => DatasetPackKind::GeoIpCountryMmdb,
            DatasetPackKindArg::GeoipAsnMmdb => DatasetPackKind::GeoIpAsnMmdb,
            DatasetPackKindArg::Winapp2Ini => DatasetPackKind::Winapp2Ini,
            DatasetPackKindArg::NsrlBloomFilter => DatasetPackKind::NsrlBloomFilter,
        }
    }
}

/// Dispatches `broomie datasets <list|install>`.
pub async fn run_datasets(
    args: DatasetsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        DatasetsSubcommand::List => {
            let events = run_command(backend, CoreCommand::ListDatasetStatuses).await?;
            let entries = extract_dataset_statuses(events)?;
            if json {
                return write_json(out, &entries);
            }
            write_datasets_human(out, &entries, cli_tr("cli.datasets.list_heading"))
        }
        DatasetsSubcommand::Install {
            pack,
            path,
            url,
            sha256,
            yes,
        } => {
            let local_path: Option<PathBuf> = path.map(resolve_cwd_path).transpose()?;
            if local_path.is_none() && url.is_none() {
                return Err(CliExitError::usage(
                    "missing_dataset_source",
                    cli_tr("cli.datasets.require_source"),
                )
                .into());
            }
            if url.is_some() && sha256.is_none() {
                return Err(CliExitError::usage(
                    "missing_dataset_sha256",
                    cli_tr("cli.datasets.require_sha256"),
                )
                .into());
            }

            let kind: DatasetPackKind = pack.into();
            if !yes {
                let source_desc = local_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .or_else(|| url.clone())
                    .unwrap_or_default();
                let prompt = cli_tr_fmt(
                    "cli.datasets.install_prompt",
                    &[("pack", kind.as_str()), ("source", &source_desc)],
                );
                if !confirm.confirm_action(&prompt, cli_tr("cli.datasets.install_action"))? {
                    return Err(
                        CliExitError::cancelled(cli_tr("cli.datasets.install_aborted")).into(),
                    );
                }
            }

            let events = run_command(
                backend,
                CoreCommand::InstallDatasetPack {
                    kind,
                    local_path,
                    url,
                    expected_sha256: sha256,
                },
            )
            .await?;
            let entries = extract_dataset_statuses(events)?;
            if json {
                return write_json(out, &entries);
            }
            write_datasets_human(out, &entries, cli_tr("cli.datasets.updated_heading"))
        }
    }
}

fn extract_dataset_statuses(events: Vec<CoreEvent>) -> miette::Result<Vec<DatasetStatusEntry>> {
    events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DatasetStatusReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "DatasetStatusReady")],
                )
            )
        })
}

fn write_datasets_human(
    out: &mut dyn Write,
    entries: &[DatasetStatusEntry],
    heading: &str,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.datasets.heading_count",
            &[
                ("heading", heading),
                ("count", &format_number(entries.len())),
            ],
        )
    )
    .into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "{}", cli_tr("cli.datasets.empty")).into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{} {} {:>10}  {}  {}",
        pad_display(cli_tr("cli.datasets.col_pack"), 20),
        pad_display(cli_tr("cli.datasets.col_state"), 10),
        cli_tr("cli.datasets.col_size"),
        pad_display(cli_tr("cli.datasets.col_name"), 26),
        cli_tr("cli.datasets.col_path"),
    )
    .into_diagnostic()?;
    for entry in entries {
        let state = if entry.installed {
            cli_tr("cli.datasets.state_installed")
        } else {
            cli_tr("cli.datasets.state_missing")
        };
        let size = entry
            .size_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "-".to_string());
        let path_str = entry
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| entry.note.clone().unwrap_or_else(|| "-".to_string()));
        writeln!(
            out,
            "{} {} {:>10}  {}  {}",
            pad_display(entry.kind.as_str(), 20),
            pad_display(state, 10),
            size,
            pad_display(&entry.name, 26),
            path_str
        )
        .into_diagnostic()?;
    }
    Ok(())
}
