use std::io::Write;
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, ExplainerKind, PlainEnglishExplanation};
use miette::{IntoDiagnostic, miette};

use crate::cli::{ExplainArgs, ExplainerKindArg};
use crate::commands::run_command;
use crate::output::{cli_tr, cli_tr_fmt, write_json};

impl From<ExplainerKindArg> for ExplainerKind {
    fn from(value: ExplainerKindArg) -> Self {
        match value {
            ExplainerKindArg::Process => ExplainerKind::Process,
            ExplainerKindArg::Persistence => ExplainerKind::Persistence,
            ExplainerKindArg::Cleaner => ExplainerKind::Cleaner,
        }
    }
}

/// Runs `broomie explain <KIND> <ID> [--detail <TEXT>] [--ai]`.
pub async fn run_explain(
    args: ExplainArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let kind: ExplainerKind = args.kind.into();
    let events = run_command(
        backend,
        CoreCommand::ExplainEntity {
            kind,
            identifier: args.identifier,
            detail: args.detail,
            use_ai_fallback: args.ai,
        },
    )
    .await?;

    let explanation: PlainEnglishExplanation = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::EntityExplained(exp) => Some(*exp),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "EntityExplained")],
                )
            )
        })?;

    if json {
        return write_json(out, &explanation);
    }

    writeln!(
        out,
        "{} ({}: {})",
        explanation.title,
        explanation.kind.as_str(),
        explanation.identifier
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.explain.category", &[("value", &explanation.category)])
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.explain.safe_action",
            &[(
                "value",
                if explanation.safe_to_disable_or_clean {
                    cli_tr("cli.explain.safe_yes")
                } else {
                    cli_tr("cli.explain.safe_caution")
                }
            )],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.explain.source",
            &[
                ("source", &explanation.source),
                ("network", &explanation.used_network.to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.explain.summary", &[("value", &explanation.summary)])
    )
    .into_diagnostic()?;
    if !explanation.safety_notes.trim().is_empty() {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.explain.safety_notes",
                &[("value", &explanation.safety_notes)],
            )
        )
        .into_diagnostic()?;
    }
    if let Some(ref note) = explanation.ai_note
        && !note.trim().is_empty()
    {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.explain.ai_note", &[("value", note)])
        )
        .into_diagnostic()?;
    }
    Ok(())
}
