use std::io::Write;
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, ExplainerKind, PlainEnglishExplanation};
use miette::{IntoDiagnostic, miette};

use crate::cli::{ExplainArgs, ExplainerKindArg};
use crate::commands::run_command;
use crate::output::write_json;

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
        .ok_or_else(|| miette!("backend did not emit EntityExplained event"))?;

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
    writeln!(out, "  Category:     {}", explanation.category).into_diagnostic()?;
    writeln!(
        out,
        "  Safe Action:  {}",
        if explanation.safe_to_disable_or_clean {
            "yes (safe to disable or clean)"
        } else {
            "caution (review safety notes)"
        }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "  Source:       {} (network={})",
        explanation.source, explanation.used_network
    )
    .into_diagnostic()?;
    writeln!(out, "  Summary:      {}", explanation.summary).into_diagnostic()?;
    if !explanation.safety_notes.trim().is_empty() {
        writeln!(out, "  Safety Notes: {}", explanation.safety_notes).into_diagnostic()?;
    }
    if let Some(ref note) = explanation.ai_note
        && !note.trim().is_empty()
    {
        writeln!(out, "  AI Note:      {note}").into_diagnostic()?;
    }
    Ok(())
}
