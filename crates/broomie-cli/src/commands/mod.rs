pub mod agents;
pub mod analytics;
pub mod analyze;
pub mod audit;
pub mod autostart;
pub mod care;
pub mod cloud;
pub mod daemon;
pub mod dev_v04;
pub mod doctor;
pub mod helper;
pub mod history;
pub mod hygiene_deep;
pub mod manpage;
pub mod monitor;
pub mod network;
pub mod optimize;
pub mod permissions;
pub mod plan;
pub mod quarantine;
pub mod radar;
pub mod recover;
pub mod rules;
pub mod scan_clean;
pub mod secret_run;
pub mod sentinel;
pub mod sleep;
pub mod slim;
pub mod smart;
pub mod status;
pub mod telemetry;
pub mod tools;
pub mod touchid;
pub mod triggers;
pub mod upgrade;
pub mod vault;

#[cfg(test)]
use std::collections::VecDeque;
use std::io::{IsTerminal, Write};
use std::path::{Component, PathBuf};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;

use broomie_core::platform::{ElevationPassword, SystemElevationRunner};
use broomie_core::{BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode};
use broomie_tui::TabId;
use clap::CommandFactory;
use miette::{IntoDiagnostic, miette};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::{
    AgentsSubcommand, AuditSubcommand, AutostartSubcommand, BundleSubcommand, Cli, CloudSubcommand,
    Commands, DaemonSubcommand, DevSubcommand, ExtensionsSubcommand, HelperSubcommand,
    HygieneSubcommand, OptimizeSubcommand, PermissionsSubcommand, PlanSubcommand,
    PrivacySubcommand, RadarSubcommand, RecoverSessionsSubcommand, RecoverSnapperSubcommand,
    RecoverSnapshotsSubcommand, RecoverSubcommand, ReportFormatArg, RulesSubcommand,
    SanitizeSubcommand, SentinelSubcommand, StartupSubcommand, TelemetrySubcommand,
    UninstallSubcommand, UninstallTraceSubcommand, VaultSubcommand,
};

/// Policy governing interactive confirmation prompts for destructive operations.
#[derive(Debug, Clone)]
pub enum ConfirmPolicy {
    /// Prompt on TTY stdin/stderr; refuse non-interactive `clean` without `-y`/`--dry-run`.
    Interactive,
    /// Automatically confirm (for `-y` or tests).
    #[cfg(test)]
    AlwaysYes,
    /// Automatically confirm and capture the prompt strings for assertions in tests.
    #[cfg(test)]
    CaptureYes(Arc<Mutex<Vec<String>>>),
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
            ConfirmPolicy::CaptureYes(captured) => {
                if let Ok(mut guard) = captured.lock() {
                    guard.push(prompt.to_string());
                }
                Ok(true)
            }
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

/// Policy governing administrator password acquisition for elevated operations.
#[derive(Debug, Clone)]
pub enum PasswordPolicy {
    /// Prompt interactively on stderr/stdin using raw mode with masked `*` feedback.
    Interactive,
    /// Read a single password line from stdin (`--password-stdin`).
    Stdin,
    /// Simulate non-interactive stdin (no TTY available) for tests.
    #[cfg(test)]
    NonInteractive,
    /// Deterministic scripted password responses for unit tests.
    #[cfg(test)]
    Scripted {
        interactive: bool,
        responses: Arc<Mutex<VecDeque<Result<String, String>>>>,
        stdin_line: Option<String>,
    },
}

impl PasswordPolicy {
    /// Creates a scripted interactive password policy yielding `passwords` in order.
    #[cfg(test)]
    pub fn scripted<I, S>(passwords: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let responses = passwords.into_iter().map(|s| Ok(s.into())).collect();
        Self::Scripted {
            interactive: true,
            responses: Arc::new(Mutex::new(responses)),
            stdin_line: None,
        }
    }

    /// Creates a scripted interactive password policy yielding success or error results in order.
    #[cfg(test)]
    pub fn scripted_results<I>(results: I) -> Self
    where
        I: IntoIterator<Item = Result<String, String>>,
    {
        Self::Scripted {
            interactive: true,
            responses: Arc::new(Mutex::new(results.into_iter().collect())),
            stdin_line: None,
        }
    }

    /// Creates a test policy simulating `--password-stdin` input from `line`.
    #[cfg(test)]
    pub fn from_stdin(line: impl Into<String>) -> Self {
        Self::Scripted {
            interactive: false,
            responses: Arc::new(Mutex::new(VecDeque::new())),
            stdin_line: Some(line.into()),
        }
    }

    /// Returns `true` if an interactive prompt can be presented to the user.
    pub fn is_interactive(&self) -> bool {
        match self {
            Self::Interactive => std::io::stdin().is_terminal(),
            Self::Stdin => false,
            #[cfg(test)]
            Self::NonInteractive => false,
            #[cfg(test)]
            Self::Scripted { interactive, .. } => *interactive,
        }
    }

    /// Prompts interactively for an admin password (or reads stdin when configured as `Stdin`).
    pub fn prompt_password(&self, prompt: &str) -> miette::Result<ElevationPassword> {
        match self {
            Self::Interactive => prompt_password_interactive(prompt),
            Self::Stdin => read_password_from_stdin(),
            #[cfg(test)]
            Self::NonInteractive => Err(miette!(
                "--elevate requires an interactive terminal or --password-stdin"
            )),
            #[cfg(test)]
            Self::Scripted {
                interactive,
                responses,
                ..
            } => {
                if !*interactive {
                    return Err(miette!(
                        "--elevate requires an interactive terminal or --password-stdin"
                    ));
                }
                let next = {
                    let mut guard = responses
                        .lock()
                        .map_err(|_| miette!("scripted password lock poisoned"))?;
                    guard.pop_front()
                };
                match next {
                    Some(Ok(pwd)) => Ok(ElevationPassword::new(pwd)),
                    Some(Err(msg)) => Err(miette!("{msg}")),
                    None => Err(miette!("test PasswordPolicy exhausted scripted responses")),
                }
            }
        }
    }

    /// Reads a single password line for `--password-stdin`.
    pub fn read_stdin_password(&self) -> miette::Result<ElevationPassword> {
        match self {
            Self::Interactive | Self::Stdin => read_password_from_stdin(),
            #[cfg(test)]
            Self::NonInteractive => read_password_from_stdin(),
            #[cfg(test)]
            Self::Scripted { stdin_line, .. } => {
                if let Some(line) = stdin_line {
                    let mut raw = Zeroizing::new(line.clone());
                    trim_trailing_line_endings(&mut raw);
                    let password = std::mem::take(&mut *raw);
                    Ok(ElevationPassword::new(password))
                } else {
                    self.prompt_password("")
                }
            }
        }
    }
}

struct RawModeGuard;

impl RawModeGuard {
    fn enter() -> miette::Result<Self> {
        crossterm::terminal::enable_raw_mode().into_diagnostic()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if crossterm::terminal::disable_raw_mode().is_err() {
            // Best-effort restore on drop; avoid writing noise to stderr during unwind.
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptStep {
    Continue,
    Submit,
    Cancel,
}

fn handle_password_key_event(
    key: crossterm::event::KeyEvent,
    buf: &mut Zeroizing<String>,
    err: &mut dyn Write,
) -> miette::Result<PromptStep> {
    if key.kind == crossterm::event::KeyEventKind::Release {
        return Ok(PromptStep::Continue);
    }

    match key.code {
        crossterm::event::KeyCode::Enter => Ok(PromptStep::Submit),
        crossterm::event::KeyCode::Esc => Ok(PromptStep::Cancel),
        crossterm::event::KeyCode::Char('c')
            if key
                .modifiers
                .contains(crossterm::event::KeyModifiers::CONTROL) =>
        {
            Ok(PromptStep::Cancel)
        }
        crossterm::event::KeyCode::Char('u')
            if key
                .modifiers
                .contains(crossterm::event::KeyModifiers::CONTROL) =>
        {
            let count = buf.chars().count();
            buf.zeroize();
            for _ in 0..count {
                write!(err, "\x08 \x08").into_diagnostic()?;
            }
            err.flush().into_diagnostic()?;
            Ok(PromptStep::Continue)
        }
        crossterm::event::KeyCode::Backspace => {
            if buf.pop().is_some() {
                write!(err, "\x08 \x08").into_diagnostic()?;
                err.flush().into_diagnostic()?;
            }
            Ok(PromptStep::Continue)
        }
        crossterm::event::KeyCode::Char(c)
            if !key
                .modifiers
                .contains(crossterm::event::KeyModifiers::CONTROL) =>
        {
            buf.push(c);
            write!(err, "*").into_diagnostic()?;
            err.flush().into_diagnostic()?;
            Ok(PromptStep::Continue)
        }
        _ => Ok(PromptStep::Continue),
    }
}

fn finish_prompt_line(err: &mut dyn Write) {
    if writeln!(err).is_err() {
        return;
    }
    if err.flush().is_err() {
        // Best-effort flush after restoring terminal line.
    }
}

fn prompt_password_interactive(prompt: &str) -> miette::Result<ElevationPassword> {
    if !std::io::stdin().is_terminal() {
        return Err(miette!(
            "--elevate requires an interactive terminal or --password-stdin"
        ));
    }

    let guard = RawModeGuard::enter()?;
    let mut err = std::io::stderr();
    write!(err, "{prompt}").into_diagnostic()?;
    err.flush().into_diagnostic()?;

    let mut buf = Zeroizing::new(String::with_capacity(256));

    loop {
        let ev = match crossterm::event::read() {
            Ok(ev) => ev,
            Err(read_err) => {
                drop(guard);
                finish_prompt_line(&mut err);
                return Err(read_err).into_diagnostic();
            }
        };

        let crossterm::event::Event::Key(key) = ev else {
            continue;
        };

        match handle_password_key_event(key, &mut buf, &mut err) {
            Ok(PromptStep::Continue) => {}
            Ok(PromptStep::Submit) => {
                let raw = std::mem::take(&mut *buf);
                drop(guard);
                writeln!(err).into_diagnostic()?;
                err.flush().into_diagnostic()?;
                return Ok(ElevationPassword::new(raw));
            }
            Ok(PromptStep::Cancel) => {
                drop(guard);
                finish_prompt_line(&mut err);
                return Err(miette!("elevation authentication cancelled"));
            }
            Err(step_err) => {
                drop(guard);
                finish_prompt_line(&mut err);
                return Err(step_err);
            }
        }
    }
}

fn trim_trailing_line_endings(buf: &mut Zeroizing<String>) {
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
}

fn read_password_from_stdin() -> miette::Result<ElevationPassword> {
    let mut raw = Zeroizing::new(String::with_capacity(256));
    std::io::stdin().read_line(&mut raw).into_diagnostic()?;
    trim_trailing_line_endings(&mut raw);
    let password = std::mem::take(&mut *raw);
    Ok(ElevationPassword::new(password))
}

/// Returns `true` when `cmd` is a human-readable interactive CLI command eligible for
/// emitting the post-command `stderr` update banner (excludes TUI, MCP, Completions,
/// Manpage, Update, Monitor, Daemon `Run`/`Schema`, Sentinel `Run`, and all `--json` outputs).
pub(crate) fn command_supports_update_notice(cmd: &Option<Commands>) -> bool {
    match cmd {
        None
        | Some(
            Commands::Mcp
            | Commands::SecretRun(_)
            | Commands::Completions(_)
            | Commands::Manpage
            | Commands::Update(_),
        ) => false,
        Some(Commands::Monitor(m)) => !m.locks.is_empty() && !m.json,
        Some(Commands::Network(a)) => !a.json,
        Some(Commands::Quarantine(a)) => !a.json,
        Some(Commands::Sleep(a)) => !a.json,
        Some(Commands::Triggers(a)) => !a.json,
        Some(Commands::HygieneDeep(a)) => !a.json,
        Some(Commands::Care(a)) => !a.json,
        Some(Commands::Analytics(a)) => !a.json,
        Some(Commands::Hygiene(a)) => match &a.command {
            HygieneSubcommand::List { json }
            | HygieneSubcommand::Run { json, .. }
            | HygieneSubcommand::InstallTimer { json, .. }
            | HygieneSubcommand::UninstallTimer { json, .. }
            | HygieneSubcommand::Status { json, .. } => !*json,
        },
        Some(Commands::Rules(a)) => match &a.command {
            RulesSubcommand::ImportCleanerml { json, .. }
            | RulesSubcommand::Install { json, .. }
            | RulesSubcommand::ImportWinapp2 { json, .. } => !*json,
        },
        Some(Commands::Doctor(a)) => !a.json,
        Some(Commands::Scan(a)) => !a.json,
        Some(Commands::Clean(a)) => !a.json,
        Some(Commands::Dev(a)) => match &a.subcommand {
            None => !a.json,
            Some(DevSubcommand::Models { json })
            | Some(DevSubcommand::AgentStorage { json, .. })
            | Some(DevSubcommand::Git { json, .. })
            | Some(DevSubcommand::Infra { json })
            | Some(DevSubcommand::WorktreeDedupe { json, .. })
            | Some(DevSubcommand::WorktreeCreate { json, .. })
            | Some(DevSubcommand::WorktreePrune { json, .. }) => !*json,
        },
        Some(Commands::Audit(a)) => match &a.command {
            AuditSubcommand::Persistence { json, .. }
            | AuditSubcommand::Secrets { json, .. }
            | AuditSubcommand::Mcp { json, .. }
            | AuditSubcommand::Permissions { json } => !*json,
        },
        Some(Commands::Scrub(a)) => !a.json,
        Some(Commands::Sanitize(a)) => match &a.command {
            SanitizeSubcommand::Probe { json, .. } => !*json,
        },
        Some(Commands::Plan(a)) => match &a.subcommand {
            None => !a.json,
            Some(PlanSubcommand::Verify { json, .. } | PlanSubcommand::Apply { json, .. }) => {
                !*json
            }
        },
        Some(Commands::Helper(h)) => match &h.command {
            HelperSubcommand::Install { json, .. }
            | HelperSubcommand::Uninstall { json, .. }
            | HelperSubcommand::Status { json } => !*json,
        },
        Some(Commands::Installers(a)) => !a.json,
        Some(Commands::Touchid(a)) => !a.json,
        Some(Commands::Slim(a)) => !a.json,
        Some(Commands::Permissions(a)) => match &a.command {
            PermissionsSubcommand::Status { json, .. }
            | PermissionsSubcommand::StabilizeSigning { json, .. } => !*json,
        },
        Some(Commands::Analyze(a)) => !a.json,
        Some(Commands::Dupes(a)) => !a.json,
        Some(Commands::Agents(a)) => match &a.command {
            AgentsSubcommand::List { json, .. } | AgentsSubcommand::Reap { json, .. } => !*json,
            AgentsSubcommand::Usage {
                json, statusline, ..
            } => !*json && !*statusline,
            AgentsSubcommand::Flight(f) => !f.json,
        },
        Some(Commands::Report(a)) => !matches!(a.format, ReportFormatArg::Json),
        Some(Commands::Radar(a)) => match &a.command {
            RadarSubcommand::Snapshot { json } | RadarSubcommand::InstallTimer { json, .. } => {
                !*json
            }
        },
        Some(Commands::Sentinel(a)) => match &a.command {
            SentinelSubcommand::Run { .. } => false,
            SentinelSubcommand::Status { json }
            | SentinelSubcommand::Events { json, .. }
            | SentinelSubcommand::Install { json }
            | SentinelSubcommand::Uninstall { json }
            | SentinelSubcommand::Clean { json, .. } => !*json,
        },
        Some(Commands::Startup(a)) => match &a.command {
            StartupSubcommand::List { json }
            | StartupSubcommand::Enable { json, .. }
            | StartupSubcommand::Disable { json, .. } => !*json,
        },
        Some(Commands::Autostart(a)) => match &a.command {
            AutostartSubcommand::Status { json }
            | AutostartSubcommand::Enable { json, .. }
            | AutostartSubcommand::Disable { json } => !*json,
        },
        Some(Commands::Uninstall(a)) => match &a.command {
            None => !a.json,
            Some(UninstallSubcommand::Trace(t)) => match &t.command {
                UninstallTraceSubcommand::Start { json, .. }
                | UninstallTraceSubcommand::Diff { json, .. }
                | UninstallTraceSubcommand::List { json, .. }
                | UninstallTraceSubcommand::Delete { json, .. } => !*json,
            },
        },
        Some(Commands::Status(a)) => !a.json && a.prometheus.is_none(),
        Some(Commands::Telemetry(a)) => match &a.command {
            TelemetrySubcommand::Bandwidth { json, .. }
            | TelemetrySubcommand::Sensors { json }
            | TelemetrySubcommand::Boot { json } => !*json,
        },
        Some(Commands::Smart(a)) => !a.json,
        Some(Commands::Cloud(a)) => match &a.command {
            CloudSubcommand::Summary { json } | CloudSubcommand::Dehydrate { json, .. } => !*json,
        },
        Some(Commands::Privacy(a)) => match &a.command {
            PrivacySubcommand::Domains { json } | PrivacySubcommand::Traces { json, .. } => !*json,
        },
        Some(Commands::Extensions(a)) => match &a.command {
            ExtensionsSubcommand::List { json } => !*json,
        },
        Some(Commands::Outdated(a)) => !a.json,
        Some(Commands::Upgrade(a)) => !a.json,
        Some(Commands::Bundle(a)) => match &a.command {
            BundleSubcommand::Export { json, .. }
            | BundleSubcommand::Diff { json, .. }
            | BundleSubcommand::Verify { json, .. } => !*json,
        },
        Some(Commands::Optimize(a)) => {
            !a.json
                && !matches!(
                    &a.command,
                    Some(OptimizeSubcommand::Apply(sub)) if sub.json
                )
                && !matches!(
                    &a.command,
                    Some(OptimizeSubcommand::WslCompact(sub)) if sub.json
                )
        }
        Some(Commands::History(a)) => !a.json,
        Some(Commands::Vault(a)) => match &a.command {
            VaultSubcommand::Protect { json, .. }
            | VaultSubcommand::List { json, .. }
            | VaultSubcommand::Restore { json, .. }
            | VaultSubcommand::Prune { json, .. } => !*json,
        },
        Some(Commands::Recover(a)) => match &a.command {
            RecoverSubcommand::Undo(u) => !u.json,
            RecoverSubcommand::Trash(t) => !t.json,
            RecoverSubcommand::Snapshots(s) => match &s.command {
                RecoverSnapshotsSubcommand::List { json }
                | RecoverSnapshotsSubcommand::Browse { json, .. }
                | RecoverSnapshotsSubcommand::Restore { json, .. } => !*json,
            },
            RecoverSubcommand::Drives(d) => !d.json,
            RecoverSubcommand::Scan(s) => !s.json,
            RecoverSubcommand::Export(e) => !e.json,
            RecoverSubcommand::Image(i) => !i.json,
            RecoverSubcommand::Partitions(p) => !p.json,
            RecoverSubcommand::Sessions(s) => match &s.command {
                RecoverSessionsSubcommand::List { json, .. }
                | RecoverSessionsSubcommand::Show { json, .. }
                | RecoverSessionsSubcommand::Delete { json, .. } => !*json,
            },
            RecoverSubcommand::RepairMp4(r) => !r.json,
            RecoverSubcommand::Ddrescue(i) => !i.json,
            RecoverSubcommand::Macb(m) => !m.json && !m.csv,
            RecoverSubcommand::Search(s) => !s.json,
            RecoverSubcommand::Snapper(s) => match &s.command {
                RecoverSnapperSubcommand::Diff { json, .. }
                | RecoverSnapperSubcommand::Rollback { json, .. } => !*json,
            },
            RecoverSubcommand::Unlock(u) => !u.json,
            RecoverSubcommand::AcrStitch(s) => !s.json,
            RecoverSubcommand::RaidScan(r) => !r.json,
        },
        Some(Commands::Daemon(a)) => match &a.command {
            DaemonSubcommand::Run { .. } | DaemonSubcommand::Schema { .. } => false,
            DaemonSubcommand::Start { json, .. }
            | DaemonSubcommand::Stop { json, .. }
            | DaemonSubcommand::Status { json }
            | DaemonSubcommand::Jobs { json }
            | DaemonSubcommand::Attach { json, .. }
            | DaemonSubcommand::Cancel { json, .. } => !*json,
        },
    }
}

/// Dispatches a detached scan (`analyze --detach`, `dupes --detach`, `scan --detach`) without constructing a fallback local backend.
pub async fn execute_detached_scan(cli: Cli, out: &mut dyn Write) -> miette::Result<()> {
    let standalone = cli.standalone;
    match cli.command {
        Some(Commands::Scan(args)) => scan_clean::run_scan_detached(args, standalone, out).await,
        Some(Commands::Analyze(args)) => analyze::run_analyze_detached(args, standalone, out).await,
        Some(Commands::Dupes(args)) => analyze::run_dupes_detached(args, standalone, out).await,
        Some(Commands::Recover(args)) => recover::run_recover_detached(args, standalone, out).await,
        _ => Err(miette!("command does not support --detach")),
    }
}

/// Dispatches parsed CLI arguments against `backend`, writing output to `out`.
pub async fn execute_cli(
    cli: Cli,
    backend: Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    execute_cli_with_policies(
        cli,
        backend,
        &ConfirmPolicy::Interactive,
        &PasswordPolicy::Interactive,
        out,
    )
    .await
}

/// Dispatches parsed CLI arguments with an explicit [`ConfirmPolicy`] (for deterministic tests).
#[allow(dead_code)]
pub async fn execute_cli_with_confirm(
    cli: Cli,
    backend: Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    execute_cli_with_policies(cli, backend, confirm, &PasswordPolicy::Interactive, out).await
}

/// Dispatches parsed CLI arguments with explicit confirmation and password policies.
pub async fn execute_cli_with_policies(
    cli: Cli,
    backend: Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    Box::pin(execute_cli_with_policies_inner(
        cli, backend, confirm, password, out,
    ))
    .await
}

async fn execute_cli_with_policies_inner(
    cli: Cli,
    backend: Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let standalone = cli.standalone;
    match cli.command {
        None => broomie_tui::run_tui(backend, None)
            .await
            .map_err(|e| miette!("{e}")),
        Some(Commands::Monitor(args)) => {
            if args.locks.is_empty() {
                broomie_tui::run_tui(backend, Some(TabId::Monitor))
                    .await
                    .map_err(|e| miette!("{e}"))
            } else {
                Box::pin(monitor::run_monitor_locks(args, &backend, out)).await
            }
        }
        Some(Commands::Network(args)) => Box::pin(network::run_network(args, &backend, out)).await,
        Some(Commands::Quarantine(args)) => {
            Box::pin(quarantine::run_quarantine(args, &backend, confirm, out)).await
        }
        Some(Commands::Sleep(args)) => {
            Box::pin(sleep::run_sleep(args, &backend, confirm, out)).await
        }
        Some(Commands::Triggers(args)) => {
            Box::pin(triggers::run_triggers(args, &backend, out)).await
        }
        Some(Commands::HygieneDeep(args)) => {
            Box::pin(hygiene_deep::run_hygiene_deep(args, &backend, confirm, out)).await
        }
        Some(Commands::Mcp) => broomie_mcp::run_stdio_server(backend)
            .await
            .map_err(|e| miette!("{e}")),
        Some(Commands::SecretRun(args)) => {
            let status = secret_run::run_secret_run(args)?;
            if status.success() {
                Ok(())
            } else {
                Err(miette!(
                    "wrapped command exited with status {}",
                    status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string())
                ))
            }
        }
        Some(Commands::Helper(args)) => {
            Box::pin(helper::run_helper(args, &backend, confirm, out)).await
        }
        Some(Commands::Daemon(args)) => Box::pin(daemon::run_daemon_command(args, out)).await,
        Some(Commands::Completions(args)) => {
            let mut cmd = Cli::command();
            clap_complete::generate(args.shell, &mut cmd, "broomie", out);
            Ok(())
        }
        Some(Commands::Manpage) => manpage::write_manpage(out),
        Some(Commands::Care(args)) => Box::pin(care::run_care(args, &backend, confirm, out)).await,
        Some(Commands::Analytics(args)) => {
            Box::pin(analytics::run_analytics(args, &backend, out)).await
        }
        Some(Commands::Hygiene(args)) => Box::pin(care::run_hygiene(args, &backend, out)).await,
        Some(Commands::Rules(args)) => {
            Box::pin(rules::run_rules(args, &backend, confirm, out)).await
        }
        Some(Commands::Doctor(args)) => Box::pin(doctor::run(args, &backend, out)).await,
        Some(Commands::Scan(args)) => {
            Box::pin(scan_clean::run_scan(args, &backend, standalone, out)).await
        }
        Some(Commands::Clean(args)) => {
            Box::pin(scan_clean::run_clean(
                args, &backend, confirm, password, out,
            ))
            .await
        }
        Some(Commands::Dev(args)) => match args.subcommand {
            None => Box::pin(scan_clean::run_dev(args, &backend, confirm, out)).await,
            Some(sub) => Box::pin(dev_v04::run_dev_subcommand(sub, &backend, confirm, out)).await,
        },
        Some(Commands::Audit(args)) => {
            Box::pin(audit::run_audit(args, &backend, confirm, out)).await
        }
        Some(Commands::Scrub(args)) => {
            Box::pin(tools::run_scrub(args, &backend, confirm, out)).await
        }
        Some(Commands::Sanitize(args)) => Box::pin(tools::run_sanitize(args, &backend, out)).await,
        Some(Commands::Plan(args)) => match args.subcommand {
            None => Box::pin(scan_clean::run_plan(args, &backend, out)).await,
            Some(sub) => Box::pin(plan::run_plan_subcommand(sub, &backend, confirm, out)).await,
        },
        Some(Commands::Installers(args)) => {
            Box::pin(scan_clean::run_installers(args, &backend, confirm, out)).await
        }
        Some(Commands::Touchid(args)) => {
            let runner: Arc<dyn broomie_core::platform::ElevationRunner> =
                Arc::new(SystemElevationRunner);
            Box::pin(touchid::run_touchid(
                args, &backend, confirm, password, &runner, out,
            ))
            .await
        }
        Some(Commands::Slim(args)) => {
            let runner: Arc<dyn broomie_core::platform::ElevationRunner> =
                Arc::new(SystemElevationRunner);
            Box::pin(slim::run_slim_with_policies(
                args, &backend, confirm, password, &runner, out,
            ))
            .await
        }
        Some(Commands::Permissions(args)) => {
            Box::pin(permissions::run_permissions(args, &backend, confirm, out)).await
        }
        Some(Commands::Analyze(args)) => {
            Box::pin(analyze::run_analyze(args, &backend, standalone, out)).await
        }
        Some(Commands::Dupes(args)) => {
            Box::pin(analyze::run_dupes(args, &backend, standalone, confirm, out)).await
        }
        Some(Commands::Agents(args)) => Box::pin(agents::run(args, &backend, confirm, out)).await,
        Some(Commands::Report(args)) => Box::pin(radar::run_report(args, &backend, out)).await,
        Some(Commands::Radar(args)) => Box::pin(radar::run_radar(args, &backend, out)).await,
        Some(Commands::Sentinel(args)) => {
            Box::pin(sentinel::run_sentinel(args, &backend, confirm, out)).await
        }
        Some(Commands::Startup(args)) => Box::pin(tools::run_startup(args, &backend, out)).await,
        Some(Commands::Autostart(args)) => {
            Box::pin(autostart::run_autostart(args, &backend, out)).await
        }
        Some(Commands::Uninstall(args)) => {
            Box::pin(tools::run_uninstall(args, &backend, confirm, out)).await
        }
        Some(Commands::Status(args)) => Box::pin(status::run_status(args, &backend, out)).await,
        Some(Commands::Telemetry(args)) => {
            Box::pin(telemetry::run_telemetry(args, &backend, out)).await
        }
        Some(Commands::Smart(args)) => {
            Box::pin(smart::run_smart(args, &backend, confirm, out)).await
        }
        Some(Commands::Cloud(args)) => {
            Box::pin(cloud::run_cloud(args, &backend, confirm, out)).await
        }
        Some(Commands::Privacy(args)) => {
            Box::pin(tools::run_privacy(args, &backend, confirm, out)).await
        }
        Some(Commands::Extensions(args)) => {
            Box::pin(tools::run_extensions(args, &backend, out)).await
        }
        Some(Commands::Update(args)) => {
            Box::pin(status::run_update(args, &backend, confirm, out)).await
        }
        Some(Commands::Outdated(args)) => Box::pin(status::run_outdated(args, &backend, out)).await,
        Some(Commands::Upgrade(args)) => {
            Box::pin(upgrade::run_upgrade(args, &backend, confirm, out)).await
        }
        Some(Commands::Bundle(args)) => Box::pin(upgrade::run_bundle(args, &backend, out)).await,
        Some(Commands::Optimize(args)) => {
            Box::pin(optimize::run(args, &backend, confirm, password, out)).await
        }
        Some(Commands::History(args)) => Box::pin(history::run(args, &backend, out)).await,
        Some(Commands::Vault(args)) => {
            Box::pin(vault::run_vault(args, &backend, confirm, out)).await
        }
        Some(Commands::Recover(args)) => {
            Box::pin(recover::run_recover(
                args, &backend, standalone, confirm, password, out,
            ))
            .await
        }
    }
}

/// Aborts a spawned `ctrl_c` listener when dropped so foreground commands never leak signal tasks.
pub(crate) struct CtrlCGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl CtrlCGuard {
    pub(crate) fn spawn(cancel: &CancellationToken) -> Self {
        let token = cancel.clone();
        let handle = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                token.cancel();
            }
        });
        Self {
            handle: Some(handle),
        }
    }
}

impl Drop for CtrlCGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn is_transient_progress_event(ev: &CoreEvent) -> bool {
    matches!(
        ev,
        CoreEvent::ScanProgress { .. }
            | CoreEvent::CleanProgress { .. }
            | CoreEvent::RecoveryScanProgress { .. }
            | CoreEvent::RecoveryCandidateFound { .. }
            | CoreEvent::DiskImageProgress(_)
    )
}

pub(crate) async fn run_command_core_with_cancel(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    cancel: CancellationToken,
    listen_ctrl_c: bool,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let _ctrl_c = listen_ctrl_c.then(|| CtrlCGuard::spawn(&cancel));
    let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);

    let exec_fut = backend.execute(cmd, tx, cancel);
    let collect_fut = async move {
        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            if !is_transient_progress_event(&ev) {
                events.push(ev);
            }
        }
        events
    };

    let (exec_res, events) = tokio::join!(exec_fut, collect_fut);
    drop(_ctrl_c);
    exec_res?;

    for ev in &events {
        match ev {
            CoreEvent::ElevationAuthFailed(msg) => {
                return Err(BroomieError::ElevationAuthFailed(msg.clone()));
            }
            CoreEvent::Error(msg) => {
                return Err(BroomieError::Other(msg.clone()));
            }
            _ => {}
        }
    }

    Ok(events)
}

pub(crate) async fn run_command_core(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    run_command_core_with_cancel(backend, cmd, CancellationToken::new(), true).await
}

pub(crate) async fn run_command(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
) -> miette::Result<Vec<CoreEvent>> {
    run_command_core(backend, cmd)
        .await
        .map_err(miette::Report::new)
}

/// Resolves relative CLI paths against the current working directory and lexically normalizes
/// `.` / `..` components so core safety checks never reject `./out` or `../out`.
pub(crate) fn resolve_cwd_path(path: PathBuf) -> miette::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Ok(path);
    }
    let joined = if path.is_absolute() {
        path
    } else {
        std::env::current_dir().into_diagnostic()?.join(path)
    };
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else if !matches!(stack.last(), Some(Component::RootDir)) {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    Ok(stack.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};

    use super::*;

    fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    #[test]
    fn password_key_events_handle_masking_backspace_ctrl_u_enter_and_cancel() {
        let mut buf = Zeroizing::new(String::new());
        let mut stderr = Vec::new();

        // Release events are ignored
        let mut rel = key(KeyCode::Char('x'), KeyModifiers::NONE);
        rel.kind = KeyEventKind::Release;
        assert_eq!(
            handle_password_key_event(rel, &mut buf, &mut stderr).expect("release"),
            PromptStep::Continue
        );
        assert!(buf.is_empty());
        assert!(stderr.is_empty());

        // Typing characters masks with '*'
        for ch in ['a', 'b', 'c'] {
            assert_eq!(
                handle_password_key_event(
                    key(KeyCode::Char(ch), KeyModifiers::NONE),
                    &mut buf,
                    &mut stderr
                )
                .expect("char"),
                PromptStep::Continue
            );
        }
        assert_eq!(buf.as_str(), "abc");
        assert_eq!(stderr, b"***");

        // Backspace erases one char and one '*'
        assert_eq!(
            handle_password_key_event(
                key(KeyCode::Backspace, KeyModifiers::NONE),
                &mut buf,
                &mut stderr
            )
            .expect("backspace"),
            PromptStep::Continue
        );
        assert_eq!(buf.as_str(), "ab");
        assert_eq!(stderr, b"***\x08 \x08");

        // Ctrl+U clears buffer and erases remaining '*'
        stderr.clear();
        assert_eq!(
            handle_password_key_event(
                key(KeyCode::Char('u'), KeyModifiers::CONTROL),
                &mut buf,
                &mut stderr
            )
            .expect("ctrl+u"),
            PromptStep::Continue
        );
        assert!(buf.is_empty());
        assert_eq!(stderr, b"\x08 \x08\x08 \x08");

        // Enter submits
        assert_eq!(
            handle_password_key_event(
                key(KeyCode::Enter, KeyModifiers::NONE),
                &mut buf,
                &mut stderr
            )
            .expect("enter"),
            PromptStep::Submit
        );

        // Esc and Ctrl+C cancel
        assert_eq!(
            handle_password_key_event(key(KeyCode::Esc, KeyModifiers::NONE), &mut buf, &mut stderr)
                .expect("esc"),
            PromptStep::Cancel
        );
        assert_eq!(
            handle_password_key_event(
                key(KeyCode::Char('c'), KeyModifiers::CONTROL),
                &mut buf,
                &mut stderr
            )
            .expect("ctrl+c"),
            PromptStep::Cancel
        );
    }

    #[test]
    fn trim_line_endings_strips_crlf() {
        let mut s = Zeroizing::new("hunter2\r\n".to_string());
        trim_trailing_line_endings(&mut s);
        assert_eq!(s.as_str(), "hunter2");
    }
}
