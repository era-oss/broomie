use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DatasetPackKind, DatasetStatusEntry};
use miette::{IntoDiagnostic, miette};

use crate::cli::{DatasetPackKindArg, DatasetsArgs, DatasetsSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path, run_command};
use crate::output::{CliExitError, format_bytes, pad_display, write_json};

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
            write_datasets_human(out, &entries, "Optional Offline Datasets")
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
                    "datasets install requires either --path <FILE> or --url <HTTPS_URL>",
                )
                .into());
            }
            if url.is_some() && sha256.is_none() {
                return Err(CliExitError::usage(
                    "missing_dataset_sha256",
                    "--sha256 <HEX> is mandatory when installing a dataset pack from --url",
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
                let prompt = format!(
                    "Install dataset pack `{}` from `{source_desc}`?",
                    kind.as_str()
                );
                if !confirm.confirm_action(&prompt, "dataset install")? {
                    return Err(CliExitError::cancelled("dataset install aborted by user").into());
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
            write_datasets_human(out, &entries, "Updated Offline Datasets")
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
        .ok_or_else(|| miette!("backend did not emit DatasetStatusReady event"))
}

fn write_datasets_human(
    out: &mut dyn Write,
    entries: &[DatasetStatusEntry],
    heading: &str,
) -> miette::Result<()> {
    writeln!(out, "{heading} ({})", entries.len()).into_diagnostic()?;
    if entries.is_empty() {
        writeln!(out, "(no dataset entries reported)").into_diagnostic()?;
        return Ok(());
    }
    writeln!(
        out,
        "{:<20} {:<10} {:>10}  {:<26}  PATH",
        "PACK", "STATE", "SIZE", "NAME"
    )
    .into_diagnostic()?;
    for entry in entries {
        let state = if entry.installed {
            "installed"
        } else {
            "missing"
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
            "{} {:<10} {:>10}  {}  {}",
            pad_display(entry.kind.as_str(), 20),
            state,
            size,
            pad_display(&entry.name, 26),
            path_str
        )
        .into_diagnostic()?;
    }
    Ok(())
}
