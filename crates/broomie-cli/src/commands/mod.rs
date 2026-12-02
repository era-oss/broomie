pub mod agents;
pub mod analyze;
pub mod doctor;
pub mod radar;
pub mod scan_clean;
pub mod tools;

use std::io::{IsTerminal, Write};
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DeletionMode};
use broomie_tui::TabId;
use clap::CommandFactory;
use miette::{IntoDiagnostic, miette};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::cli::{Cli, Commands};

/// Policy governing interactive confirmation prompts for destructive operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmPolicy {
    /// Prompt on TTY stdin/stderr; refuse non-interactive `clean` without `-y`/`--dry-run`.
    Interactive,
    /// Automatically confirm (for `-y` or tests).
    #[cfg(test)]
    AlwaysYes,
    /// Automatically decline (for testing user cancellation).
    #[cfg(test)]
    AlwaysNo,
    /// Simulate non-interactive stdin (refuses `clean` without `-y`/`--dry-run`).
    #[cfg(test)]
    RefuseNonInteractive,
}

impl ConfirmPolicy {
    pub fn confirm_destructive(&self, prompt: &str, mode: DeletionMode) -> miette::Result<bool> {
        self.confirm_action(prompt, &format!("{mode:?} clean"))
    }

    pub fn confirm_action(&self, prompt: &str, action_label: &str) -> miette::Result<bool> {
        match self {
            #[cfg(test)]
            ConfirmPolicy::AlwaysYes => Ok(true),
            #[cfg(test)]
            ConfirmPolicy::AlwaysNo => Ok(false),
            #[cfg(test)]
            ConfirmPolicy::RefuseNonInteractive => Err(miette!(
                "refusing non-interactive {action_label} without -y or --dry-run"
            )),
            ConfirmPolicy::Interactive => {
                if !std::io::stdin().is_terminal() {
                    return Err(miette!(
                        "refusing non-interactive {action_label} without -y or --dry-run"
                    ));
                }
                prompt_stderr_stdin(prompt)
            }
        }
    }
}

pub fn parse_confirmation_answer(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn prompt_stderr_stdin(prompt: &str) -> miette::Result<bool> {
    let mut err = std::io::stderr();
    write!(err, "{prompt} [y/N]: ").into_diagnostic()?;
    err.flush().into_diagnostic()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).into_diagnostic()?;
    Ok(parse_confirmation_answer(&input))
}

/// Dispatches parsed CLI arguments against `backend`, writing output to `out`.
pub async fn execute_cli(
    cli: Cli,
    backend: Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    execute_cli_with_confirm(cli, backend, &ConfirmPolicy::Interactive, out).await
}

/// Dispatches parsed CLI arguments with an explicit [`ConfirmPolicy`] (for deterministic tests).
pub async fn execute_cli_with_confirm(
    cli: Cli,
    backend: Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match cli.command {
        None => broomie_tui::run_tui(backend, None)
            .await
            .map_err(|e| miette!("{e}")),
        Some(Commands::Monitor) => broomie_tui::run_tui(backend, Some(TabId::Monitor))
            .await
            .map_err(|e| miette!("{e}")),
        Some(Commands::Mcp) => broomie_mcp::run_stdio_server(backend)
            .await
            .map_err(|e| miette!("{e}")),
        Some(Commands::Completions(args)) => {
            let mut cmd = Cli::command();
            clap_complete::generate(args.shell, &mut cmd, "broomie", out);
            Ok(())
        }
        Some(Commands::Doctor(args)) => doctor::run(args, &backend, out).await,
        Some(Commands::Scan(args)) => scan_clean::run_scan(args, &backend, out).await,
        Some(Commands::Clean(args)) => scan_clean::run_clean(args, &backend, confirm, out).await,
        Some(Commands::Dev(args)) => scan_clean::run_dev(args, &backend, confirm, out).await,
        Some(Commands::Analyze(args)) => analyze::run_analyze(args, &backend, out).await,
        Some(Commands::Dupes(args)) => analyze::run_dupes(args, &backend, out).await,
        Some(Commands::Agents(args)) => agents::run(args, &backend, confirm, out).await,
        Some(Commands::Report(args)) => radar::run_report(args, &backend, out).await,
        Some(Commands::Radar(args)) => radar::run_radar(args, &backend, out).await,
        Some(Commands::Startup(args)) => tools::run_startup(args, &backend, out).await,
        Some(Commands::Uninstall(args)) => tools::run_uninstall(args, &backend, confirm, out).await,
    }
}

pub(crate) async fn run_command(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
) -> miette::Result<Vec<CoreEvent>> {
    let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);
    let cancel = CancellationToken::new();

    let exec_fut = backend.execute(cmd, tx, cancel);
    let collect_fut = async move {
        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            events.push(ev);
        }
        events
    };

    let (exec_res, events) = tokio::join!(exec_fut, collect_fut);
    exec_res.map_err(miette::Report::new)?;

    for ev in &events {
        if let CoreEvent::Error(msg) = ev {
            return Err(miette!("{msg}"));
        }
    }

    Ok(events)
}
