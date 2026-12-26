pub mod agents;
pub mod analytics;
pub mod analyze;
pub mod audit;
pub mod autostart;
pub mod backups;
pub mod care;
pub mod ci_clean;
pub mod cloud;
pub mod config;
pub mod config_llm;
pub mod daemon;
pub mod datasets;
pub mod dev_v04;
pub mod diagnostics;
pub mod disk;
pub mod doctor;
pub mod envelope;
pub mod explain;
pub mod fleet;
pub mod forecast;
pub mod forensics;
pub mod helper;
pub mod history;
pub mod hygiene_deep;
pub mod integrations;
pub mod manpage;
pub mod mcp;
pub mod mcp_guard;
pub mod monitor;
pub mod network;
pub mod optimize;
pub mod permissions;
pub mod plan;
pub mod policy;
pub mod pools;
pub mod probalance;
pub mod quarantine;
pub mod radar;
pub mod recover;
pub mod rules;
pub mod sandbox_run;
pub mod scan_clean;
pub mod secret_run;
pub mod sentinel;
pub mod skill;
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

use std::collections::HashSet;
#[cfg(test)]
use std::collections::VecDeque;
use std::io::{IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;

use broomie_core::cleaners::{CleanerCategory, RiskLevel};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, OsKind, PlatformProfile, SystemElevationRunner,
};
use broomie_core::{BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode};
use broomie_tui::TabId;
use clap::CommandFactory;
use miette::{IntoDiagnostic, miette};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::{Cli, Commands, DaemonSubcommand, ReportFormatArg};
use crate::output::{
    CLI_LANG, CliExitError, CliRuntimeOptions, cli_tr, cli_tr_fmt, effective_no_color,
    resolve_cli_language,
};

pub(crate) fn deletion_mode_label(mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::Trash => cli_tr("cli.common.mode_trash"),
        DeletionMode::Permanent => cli_tr("cli.common.mode_permanent"),
        DeletionMode::Shred => cli_tr("cli.common.mode_shred"),
        DeletionMode::DryRun => cli_tr("cli.common.mode_dry_run"),
    }
}

pub(crate) fn risk_level_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => cli_tr("cli.common.risk_safe"),
        RiskLevel::Moderate => cli_tr("cli.common.risk_moderate"),
        RiskLevel::Caution => cli_tr("cli.common.risk_caution"),
    }
}

pub(crate) fn cleaner_category_label(cat: CleanerCategory) -> &'static str {
    match cat {
        CleanerCategory::System => cli_tr("cli.common.cat_system"),
        CleanerCategory::Browser => cli_tr("cli.common.cat_browser"),
        CleanerCategory::App => cli_tr("cli.common.cat_app"),
        CleanerCategory::DevGlobal => cli_tr("cli.common.cat_dev_global"),
        CleanerCategory::DevProject => cli_tr("cli.common.cat_dev_project"),
        CleanerCategory::Privacy => cli_tr("cli.common.cat_privacy"),
        CleanerCategory::AiAgent => cli_tr("cli.common.cat_ai_agent"),
        CleanerCategory::Remnant => cli_tr("cli.common.cat_remnant"),
        CleanerCategory::Duplicate => cli_tr("cli.common.cat_duplicate"),
        CleanerCategory::Disk => cli_tr("cli.common.cat_disk"),
    }
}

pub(crate) fn clean_outcome_label(outcome: &str) -> &str {
    match outcome {
        "succeeded" | "Succeeded" => cli_tr("cli.common.outcome_succeeded"),
        "skipped" | "Skipped" => cli_tr("cli.common.outcome_skipped"),
        "failed" | "Failed" => cli_tr("cli.common.outcome_failed"),
        "dry_run" | "DryRun" => cli_tr("cli.common.outcome_dry_run"),
        other => other,
    }
}

pub(crate) fn os_kind_short(os: &OsKind) -> &'static str {
    match os {
        OsKind::Linux(_) => "Linux",
        OsKind::MacOs { .. } => "macOS",
        OsKind::Windows { .. } => "Windows",
    }
}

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
        let action = match mode {
            DeletionMode::Trash => cli_tr("cli.mod.action_trash_clean"),
            DeletionMode::Permanent => cli_tr("cli.mod.action_permanent_clean"),
            DeletionMode::Shred => cli_tr("cli.mod.action_shred_clean"),
            DeletionMode::DryRun => cli_tr("cli.mod.action_dry_run_clean"),
        };
        self.confirm_action(prompt, action)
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
            ConfirmPolicy::RefuseNonInteractive => Err(CliExitError::usage(
                "non_interactive_confirmation_required",
                cli_tr_fmt(
                    "cli.mod.refuse_non_interactive",
                    &[("action", action_label)],
                ),
            )
            .into()),
            ConfirmPolicy::Interactive => {
                if !std::io::stdin().is_terminal() {
                    return Err(CliExitError::usage(
                        "non_interactive_confirmation_required",
                        cli_tr_fmt(
                            "cli.mod.refuse_non_interactive",
                            &[("action", action_label)],
                        ),
                    )
                    .into());
                }
                prompt_stderr_stdin(prompt)
            }
        }
    }

    /// Prompts on interactive TTY (or honors explicit test policy), while allowing
    /// non-TTY batch scripts for lightweight configuration/timer/trigger toggles.
    pub fn confirm_optional_non_tty(
        &self,
        prompt: &str,
        action_label: &str,
    ) -> miette::Result<bool> {
        let _ = action_label;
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
            ConfirmPolicy::RefuseNonInteractive => Err(CliExitError::usage(
                "non_interactive_confirmation_required",
                cli_tr_fmt(
                    "cli.mod.refuse_non_interactive",
                    &[("action", action_label)],
                ),
            )
            .into()),
            ConfirmPolicy::Interactive => {
                if !std::io::stdin().is_terminal() {
                    Ok(true)
                } else {
                    prompt_stderr_stdin(prompt)
                }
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
            Self::NonInteractive => Err(CliExitError::usage(
                "usage_error",
                cli_tr("cli.mod.elevate_requires_tty_or_stdin"),
            )
            .into()),
            #[cfg(test)]
            Self::Scripted {
                interactive,
                responses,
                ..
            } => {
                if !*interactive {
                    return Err(CliExitError::usage(
                        "usage_error",
                        cli_tr("cli.mod.elevate_requires_tty_or_stdin"),
                    )
                    .into());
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
            if !key.modifiers.intersects(
                crossterm::event::KeyModifiers::CONTROL
                    | crossterm::event::KeyModifiers::ALT
                    | crossterm::event::KeyModifiers::SUPER,
            ) =>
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
        return Err(CliExitError::usage(
            "usage_error",
            cli_tr("cli.mod.elevate_requires_tty_or_stdin"),
        )
        .into());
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
                return Err(
                    CliExitError::cancelled(cli_tr("cli.mod.elevation_auth_cancelled")).into(),
                );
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

const MAX_STDIN_PASSWORD_BYTES: u64 = 64 * 1024;

fn read_password_from_reader<R: std::io::BufRead>(reader: R) -> miette::Result<ElevationPassword> {
    use std::io::BufRead as _;
    let mut raw = Zeroizing::new(String::with_capacity(256));
    // Allow up to 2 trailing line-ending bytes (`\r\n`) so an exact 64 KiB password fits.
    let mut limited = reader.take(MAX_STDIN_PASSWORD_BYTES + 3);
    limited.read_line(&mut raw).into_diagnostic()?;
    trim_trailing_line_endings(&mut raw);
    if raw.len() as u64 > MAX_STDIN_PASSWORD_BYTES {
        return Err(CliExitError::usage(
            "password_too_long",
            "elevation password from stdin exceeds 64 KiB limit",
        )
        .into());
    }
    let password = std::mem::take(&mut *raw);
    Ok(ElevationPassword::new(password))
}

fn read_password_from_stdin() -> miette::Result<ElevationPassword> {
    let stdin = std::io::stdin();
    read_password_from_reader(stdin.lock())
}

/// Returns `true` when `cli` is a human-readable interactive CLI invocation eligible for
/// emitting the post-command `stderr` update banner (excludes TUI, MCP, Completions,
/// Manpage, Update, Monitor, Daemon `Run`/`Schema`, Sentinel `Run`, `--quiet`, and all `--json` outputs).
pub(crate) fn command_supports_update_notice(cli: &Cli) -> bool {
    if cli.json || cli.quiet {
        return false;
    }
    match &cli.command {
        None => false,
        Some(Commands::Mcp(m)) if m.command.is_none() => false,
        Some(
            Commands::SandboxRun(_)
            | Commands::McpGuard(_)
            | Commands::SecretRun(_)
            | Commands::Completions(_)
            | Commands::Manpage
            | Commands::Update(_),
        ) => false,
        Some(Commands::Monitor(m)) => !m.locks.is_empty(),
        Some(Commands::Report(a)) => !matches!(a.format, ReportFormatArg::Json),
        Some(Commands::Agents(a)) => match &a.command {
            crate::cli::AgentsSubcommand::Usage { statusline, .. } => !*statusline,
            _ => true,
        },
        Some(Commands::Sentinel(a)) => {
            !matches!(a.command, crate::cli::SentinelSubcommand::Run { .. })
        }
        Some(Commands::Status(a)) => a.prometheus.is_none(),
        Some(Commands::Recover(a)) => match &a.command {
            crate::cli::RecoverSubcommand::Macb(m) => !m.csv,
            _ => true,
        },
        Some(Commands::Daemon(a)) => !matches!(
            a.command,
            DaemonSubcommand::Run { .. } | DaemonSubcommand::Schema
        ),
        _ => true,
    }
}

/// Dispatches a detached scan (`analyze --detach`, `dupes --detach`, `scan --detach`, `recover ... --detach`) without constructing a fallback local backend.
pub async fn execute_detached_scan(cli: Cli, out: &mut dyn Write) -> miette::Result<()> {
    let standalone = cli.standalone;
    let json = cli.json;
    match cli.command {
        Some(Commands::Scan(args)) => {
            scan_clean::run_scan_detached(args, json, standalone, out).await
        }
        Some(Commands::Analyze(args)) => {
            analyze::run_analyze_detached(args, json, standalone, out).await
        }
        Some(Commands::Dupes(args)) => {
            analyze::run_dupes_detached(args, json, standalone, out).await
        }
        Some(Commands::Recover(args)) => {
            recover::run_recover_detached(args, json, standalone, out).await
        }
        _ => Err(
            CliExitError::usage("detach_unsupported", cli_tr("cli.mod.detach_unsupported")).into(),
        ),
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
#[cfg(test)]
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
    let lang = resolve_cli_language(cli.lang.map(Into::into), Some(backend.config().lang));
    CLI_LANG
        .scope(
            lang,
            Box::pin(execute_cli_with_policies_inner(
                cli, backend, confirm, password, out,
            )),
        )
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
    let json = cli.json;
    let lang = resolve_cli_language(cli.lang.map(Into::into), Some(backend.config().lang));
    let runtime_opts = CliRuntimeOptions {
        json: cli.json,
        quiet: cli.quiet,
        verbose: cli.verbose,
        no_color: effective_no_color(cli.no_color),
        lang,
    };
    match cli.command {
        None => {
            if runtime_opts.json {
                return Err(CliExitError::usage(
                    "json_requires_subcommand",
                    cli_tr("cli.mod.json_requires_subcommand"),
                )
                .into());
            }
            broomie_tui::run_tui_with_language(backend, None, Some(lang))
                .await
                .map_err(|e| miette!("{e}"))
        }
        Some(Commands::Monitor(args)) => {
            if args.locks.is_empty() {
                if runtime_opts.json {
                    return Err(CliExitError::usage(
                        "monitor_json_requires_locks",
                        cli_tr("cli.mod.monitor_json_requires_locks"),
                    )
                    .into());
                }
                broomie_tui::run_tui_with_language(backend, Some(TabId::Monitor), Some(lang))
                    .await
                    .map_err(|e| miette!("{e}"))
            } else {
                Box::pin(monitor::run_monitor_locks(args, json, &backend, out)).await
            }
        }
        Some(Commands::Network(args)) => {
            Box::pin(network::run_network(args, json, &backend, out)).await
        }
        Some(Commands::Quarantine(args)) => {
            Box::pin(quarantine::run_quarantine(
                args, json, &backend, confirm, out,
            ))
            .await
        }
        Some(Commands::Sleep(args)) => {
            Box::pin(sleep::run_sleep(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Triggers(args)) => {
            Box::pin(triggers::run_triggers(args, json, &backend, confirm, out)).await
        }
        Some(Commands::HygieneDeep(args)) => {
            Box::pin(hygiene_deep::run_hygiene_deep(
                args, json, &backend, confirm, out,
            ))
            .await
        }
        Some(Commands::Config(args)) => {
            Box::pin(config::run_config(
                args, json, &backend, confirm, password, out,
            ))
            .await
        }
        Some(Commands::Diagnostics(args)) => {
            Box::pin(diagnostics::run_diagnostics(
                args, json, &backend, confirm, out,
            ))
            .await
        }
        Some(Commands::Datasets(args)) => {
            Box::pin(datasets::run_datasets(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Probalance(args)) => {
            Box::pin(probalance::run_probalance(
                args, json, &backend, confirm, out,
            ))
            .await
        }
        Some(Commands::Forensics(args)) => {
            Box::pin(forensics::run_forensics(args, json, &backend, out)).await
        }
        Some(Commands::Explain(args)) => {
            Box::pin(explain::run_explain(args, json, &backend, out)).await
        }
        Some(Commands::Disk(args)) => {
            Box::pin(disk::run_disk(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Forecast(args)) => {
            Box::pin(forecast::run_forecast(args, json, &backend, out)).await
        }
        Some(Commands::Pools(args)) => Box::pin(pools::run_pools(args, json, &backend, out)).await,
        Some(Commands::Policy(args)) => {
            Box::pin(policy::run_policy(args, json, &backend, out)).await
        }
        Some(Commands::Envelope(args)) => {
            Box::pin(envelope::run_envelope(args, json, &backend, out)).await
        }
        Some(Commands::CiClean(args)) => {
            Box::pin(ci_clean::run_ci_clean(args, json, &backend, out)).await
        }
        Some(Commands::Fleet(args)) => Box::pin(fleet::run_fleet(args, json, &backend, out)).await,
        Some(Commands::Mcp(args)) => Box::pin(mcp::run_mcp(args, json, &backend, out)).await,
        Some(Commands::SandboxRun(args)) => {
            let status = sandbox_run::run_sandbox_run(args, json, out)?;
            if status.success() {
                Ok(())
            } else {
                let status_str = status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| cli_tr("cli.common.signal").to_string());
                Err(miette!(
                    "{}",
                    cli_tr_fmt("cli.mod.wrapped_cmd_exited", &[("status", &status_str)])
                ))
            }
        }
        Some(Commands::McpGuard(args)) => {
            let code = mcp_guard::run_mcp_guard_cli(args)?;
            if code == 0 {
                Ok(())
            } else {
                Err(miette!(
                    "{}",
                    cli_tr_fmt(
                        "cli.mod.wrapped_cmd_exited",
                        &[("status", &code.to_string())],
                    )
                ))
            }
        }
        Some(Commands::SecretRun(args)) => {
            let status = secret_run::run_secret_run(args)?;
            if status.success() {
                Ok(())
            } else {
                let status_str = status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| cli_tr("cli.common.signal").to_string());
                Err(miette!(
                    "{}",
                    cli_tr_fmt("cli.mod.wrapped_cmd_exited", &[("status", &status_str)])
                ))
            }
        }
        Some(Commands::Helper(args)) => {
            Box::pin(helper::run_helper(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Daemon(args)) => Box::pin(daemon::run_daemon_command(args, json, out)).await,
        Some(Commands::Completions(args)) => {
            let mut cmd = Cli::command();
            clap_complete::generate(args.shell, &mut cmd, "broomie", out);
            Ok(())
        }
        Some(Commands::Manpage) => manpage::write_manpage(out),
        Some(Commands::Care(args)) => {
            Box::pin(care::run_care(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Analytics(args)) => {
            Box::pin(analytics::run_analytics(args, json, &backend, out)).await
        }
        Some(Commands::Hygiene(args)) => {
            Box::pin(care::run_hygiene(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Rules(args)) => {
            Box::pin(rules::run_rules(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Doctor(args)) => Box::pin(doctor::run(args, json, &backend, out)).await,
        Some(Commands::Scan(args)) => {
            Box::pin(scan_clean::run_scan(args, json, &backend, standalone, out)).await
        }
        Some(Commands::Clean(args)) => {
            Box::pin(scan_clean::run_clean(
                args, json, &backend, confirm, password, out,
            ))
            .await
        }
        Some(Commands::Dev(args)) => match args.subcommand {
            None => Box::pin(scan_clean::run_dev(args, json, &backend, confirm, out)).await,
            Some(sub) => {
                Box::pin(dev_v04::run_dev_subcommand(
                    sub, json, &backend, confirm, out,
                ))
                .await
            }
        },
        Some(Commands::Audit(args)) => {
            Box::pin(audit::run_audit(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Scrub(args)) => {
            Box::pin(tools::run_scrub(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Sanitize(args)) => {
            Box::pin(tools::run_sanitize(args, json, &backend, out)).await
        }
        Some(Commands::Plan(args)) => match args.subcommand {
            None => Box::pin(scan_clean::run_plan(args, json, &backend, out)).await,
            Some(sub) => {
                Box::pin(plan::run_plan_subcommand(sub, json, &backend, confirm, out)).await
            }
        },
        Some(Commands::Installers(args)) => {
            Box::pin(scan_clean::run_installers(
                args, json, &backend, confirm, out,
            ))
            .await
        }
        Some(Commands::Touchid(args)) => {
            let runner: Arc<dyn broomie_core::platform::ElevationRunner> =
                Arc::new(SystemElevationRunner);
            Box::pin(touchid::run_touchid(
                args, json, &backend, confirm, password, &runner, out,
            ))
            .await
        }
        Some(Commands::Slim(args)) => {
            let runner: Arc<dyn broomie_core::platform::ElevationRunner> =
                Arc::new(SystemElevationRunner);
            Box::pin(slim::run_slim_with_policies(
                args, json, &backend, confirm, password, &runner, out,
            ))
            .await
        }
        Some(Commands::Permissions(args)) => {
            Box::pin(permissions::run_permissions(
                args, json, &backend, confirm, out,
            ))
            .await
        }
        Some(Commands::Analyze(args)) => {
            Box::pin(analyze::run_analyze(args, json, &backend, standalone, out)).await
        }
        Some(Commands::Dupes(args)) => {
            Box::pin(analyze::run_dupes(
                args, json, &backend, standalone, confirm, out,
            ))
            .await
        }
        Some(Commands::Agents(args)) => {
            Box::pin(agents::run(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Report(args)) => {
            Box::pin(radar::run_report(args, json, &backend, out)).await
        }
        Some(Commands::Radar(args)) => {
            Box::pin(radar::run_radar(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Sentinel(args)) => {
            Box::pin(sentinel::run_sentinel(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Startup(args)) => {
            Box::pin(tools::run_startup(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Autostart(args)) => {
            Box::pin(autostart::run_autostart(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Uninstall(args)) => {
            Box::pin(tools::run_uninstall(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Status(args)) => {
            Box::pin(status::run_status(args, json, &backend, out)).await
        }
        Some(Commands::Telemetry(args)) => {
            Box::pin(telemetry::run_telemetry(args, json, &backend, out)).await
        }
        Some(Commands::Smart(args)) => {
            Box::pin(smart::run_smart(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Cloud(args)) => {
            Box::pin(cloud::run_cloud(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Privacy(args)) => {
            Box::pin(tools::run_privacy(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Extensions(args)) => {
            Box::pin(tools::run_extensions(args, json, &backend, out)).await
        }
        Some(Commands::Update(args)) => {
            Box::pin(status::run_update(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Outdated(args)) => {
            Box::pin(status::run_outdated(args, json, &backend, out)).await
        }
        Some(Commands::Upgrade(args)) => {
            Box::pin(upgrade::run_upgrade(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Bundle(args)) => {
            Box::pin(upgrade::run_bundle(args, json, &backend, out)).await
        }
        Some(Commands::Optimize(args)) => {
            Box::pin(optimize::run(args, json, &backend, confirm, password, out)).await
        }
        Some(Commands::History(args)) => Box::pin(history::run(args, json, &backend, out)).await,
        Some(Commands::Vault(args)) => {
            Box::pin(vault::run_vault(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Backups(args)) => {
            Box::pin(backups::run_backups(args, json, &backend, confirm, out)).await
        }
        Some(Commands::Skill(args)) => Box::pin(skill::run_skill(args, json, &backend, out)).await,
        Some(Commands::Integrations(args)) => {
            Box::pin(integrations::run_integrations(args, json, &backend, out)).await
        }
        Some(Commands::Recover(args)) => {
            Box::pin(recover::run_recover(
                args, json, &backend, standalone, confirm, password, out,
            ))
            .await
        }
    }
}

pub(crate) fn resolve_pre_mutation_mode(
    snapshot: bool,
    no_snapshot: bool,
) -> miette::Result<Option<broomie_core::PreMutationMode>> {
    let mode = broomie_core::PreMutationMode::from_cli_flags(snapshot, no_snapshot)
        .map_err(|e| CliExitError::usage("conflicting_flags", e.to_string()))?;
    if snapshot || no_snapshot {
        Ok(Some(mode))
    } else {
        Ok(None)
    }
}

pub(crate) async fn run_with_pre_mutation_mode<F, T>(
    backend: &Arc<dyn CoreBackend>,
    override_mode: Option<broomie_core::PreMutationMode>,
    dry_run: bool,
    fut: F,
) -> miette::Result<T>
where
    F: std::future::Future<Output = miette::Result<T>>,
{
    let Some(requested_mode) = override_mode.filter(|_| !dry_run) else {
        return fut.await;
    };
    let original_cfg = backend.config();
    if original_cfg.pre_mutation_policy.mode == requested_mode {
        return fut.await;
    }
    let mut updated_cfg = original_cfg.clone();
    updated_cfg.pre_mutation_policy.mode = requested_mode;
    run_command(backend, CoreCommand::SaveConfig(Box::new(updated_cfg))).await?;
    let res = fut.await;
    drop(run_command(backend, CoreCommand::SaveConfig(Box::new(original_cfg))).await);
    res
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

pub(crate) const MAX_AUTH_ATTEMPTS: usize = 3;

pub(crate) enum ElevationAttempt<T> {
    Done(T),
    AuthFailed(String),
    Failed(miette::Report),
}

impl<T> ElevationAttempt<T> {
    pub(crate) fn from_core_result(res: Result<T, BroomieError>) -> Self {
        match res {
            Ok(v) => Self::Done(v),
            Err(BroomieError::ElevationAuthFailed(msg)) => Self::AuthFailed(msg),
            Err(err) => Self::Failed(miette::Report::new(err)),
        }
    }
}

pub(crate) struct ElevationRetryConfig<'a> {
    pub profile: &'a PlatformProfile,
    pub password_policy: &'a PasswordPolicy,
    pub password_stdin: bool,
    pub passwordless_available: bool,
    pub native_notice: Option<&'a str>,
    pub interactive_prompt: &'a str,
}

pub(crate) enum ElevationRetryOutcome<T> {
    Completed(T),
    NonInteractive,
}

/// Runs a privileged CLI operation across native prompt, `--password-stdin`,
/// cached/passwordless `sudo`, and bounded interactive password retry attempts.
pub(crate) async fn execute_with_elevation_retries<T, F, Fut>(
    cfg: ElevationRetryConfig<'_>,
    mut attempt_fn: F,
) -> miette::Result<ElevationRetryOutcome<T>>
where
    F: FnMut(ElevationCredential) -> Fut,
    Fut: std::future::Future<Output = miette::Result<ElevationAttempt<T>>>,
{
    if !cfg.profile.supports_password_elevation() {
        if let Some(notice) = cfg.native_notice {
            let mut err = std::io::stderr();
            if writeln!(err, "{notice}").is_err() {
                // Non-fatal stderr notice failure; proceed with native elevation prompt.
            }
        }
        return match attempt_fn(ElevationCredential::NativePrompt).await? {
            ElevationAttempt::Done(v) => Ok(ElevationRetryOutcome::Completed(v)),
            ElevationAttempt::AuthFailed(msg) => Err(miette!(
                "{}",
                cli_tr_fmt("cli.mod.elevation_auth_failed", &[("reason", &msg)])
            )),
            ElevationAttempt::Failed(report) => Err(report),
        };
    }

    if cfg.password_stdin {
        let stdin_policy = match cfg.password_policy {
            PasswordPolicy::Interactive => PasswordPolicy::Stdin,
            other => other.clone(),
        };
        let pwd = stdin_policy.read_stdin_password()?;
        return match attempt_fn(ElevationCredential::Password(pwd)).await? {
            ElevationAttempt::Done(v) => Ok(ElevationRetryOutcome::Completed(v)),
            ElevationAttempt::AuthFailed(msg) => Err(miette!(
                "{}",
                cli_tr_fmt("cli.mod.elevation_auth_failed", &[("reason", &msg)])
            )),
            ElevationAttempt::Failed(report) => Err(report),
        };
    }

    if cfg.passwordless_available {
        let empty = ElevationCredential::Password(ElevationPassword::new(String::new()));
        match attempt_fn(empty).await? {
            ElevationAttempt::Done(v) => return Ok(ElevationRetryOutcome::Completed(v)),
            ElevationAttempt::AuthFailed(_) => {
                // Cached/passwordless sudo unavailable or expired; fall through to interactive prompt.
            }
            ElevationAttempt::Failed(report) => return Err(report),
        }
    }

    if cfg.password_policy.is_interactive() {
        for attempt in 0..MAX_AUTH_ATTEMPTS {
            let policy = cfg.password_policy.clone();
            let prompt_owned = cfg.interactive_prompt.to_string();
            let pwd = tokio::task::spawn_blocking(move || policy.prompt_password(&prompt_owned))
                .await
                .into_diagnostic()??;
            match attempt_fn(ElevationCredential::Password(pwd)).await? {
                ElevationAttempt::Done(v) => return Ok(ElevationRetryOutcome::Completed(v)),
                ElevationAttempt::AuthFailed(msg) => {
                    if attempt + 1 < MAX_AUTH_ATTEMPTS {
                        let mut err = std::io::stderr();
                        if writeln!(
                            err,
                            "{}",
                            cli_tr_fmt("cli.mod.auth_retry_prompt", &[("reason", &msg)])
                        )
                        .is_err()
                        {
                            // Non-fatal stderr notice failure; continue retry loop.
                        }
                    } else {
                        return Err(miette!(
                            "{}",
                            cli_tr_fmt(
                                "cli.mod.elevation_auth_failed_attempts",
                                &[
                                    ("attempts", &MAX_AUTH_ATTEMPTS.to_string()),
                                    ("reason", &msg)
                                ]
                            )
                        ));
                    }
                }
                ElevationAttempt::Failed(report) => return Err(report),
            }
        }
        return Err(miette!(
            "{}",
            cli_tr_fmt(
                "cli.mod.elevation_auth_failed_max",
                &[("attempts", &MAX_AUTH_ATTEMPTS.to_string())]
            )
        ));
    }

    Ok(ElevationRetryOutcome::NonInteractive)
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

pub(crate) fn load_paths_from_source(
    source: &Path,
    null_delimited: bool,
) -> miette::Result<Vec<PathBuf>> {
    const MAX_PATHS_INPUT_BYTES: usize = 16 * 1024 * 1024;
    let raw_bytes = if source == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .take((MAX_PATHS_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .into_diagnostic()?;
        if buf.len() > MAX_PATHS_INPUT_BYTES {
            return Err(CliExitError::usage(
                "paths_input_too_large",
                cli_tr("cli.mod.stdin_paths_too_large"),
            )
            .into());
        }
        buf
    } else {
        let resolved = resolve_cwd_path(source.to_path_buf())?;
        let meta = std::fs::metadata(&resolved).into_diagnostic()?;
        if meta.is_dir() {
            return Err(CliExitError::usage(
                "paths_input_is_directory",
                cli_tr_fmt(
                    "cli.mod.paths_target_is_dir",
                    &[("path", &resolved.display().to_string())],
                ),
            )
            .into());
        }
        if meta.len() > MAX_PATHS_INPUT_BYTES as u64 {
            return Err(CliExitError::usage(
                "paths_input_too_large",
                cli_tr_fmt(
                    "cli.mod.paths_file_too_large",
                    &[("path", &resolved.display().to_string())],
                ),
            )
            .into());
        }
        std::fs::read(&resolved).into_diagnostic()?
    };

    let parsed = parse_paths_from_bytes(&raw_bytes, null_delimited)?;
    let mut seen = HashSet::new();
    let mut resolved_out = Vec::with_capacity(parsed.len());
    for p in parsed {
        let abs = resolve_cwd_path(p)?;
        if seen.insert(abs.clone()) {
            resolved_out.push(abs);
        }
    }
    if resolved_out.is_empty() {
        return Err(
            CliExitError::usage("empty_paths_input", cli_tr("cli.mod.empty_paths_input")).into(),
        );
    }
    Ok(resolved_out)
}

pub(crate) fn parse_paths_from_bytes(
    raw_bytes: &[u8],
    null_delimited: bool,
) -> miette::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if null_delimited {
        for chunk in raw_bytes.split(|&b| b == 0) {
            if chunk.is_empty() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::ffi::OsString;
                use std::os::unix::ffi::OsStringExt;
                out.push(PathBuf::from(OsString::from_vec(chunk.to_vec())));
            }
            #[cfg(not(unix))]
            {
                let s = std::str::from_utf8(chunk).map_err(|e| {
                    miette::Report::new(CliExitError::usage(
                        "invalid_paths_encoding",
                        cli_tr_fmt("cli.mod.non_utf8_nul_path", &[("error", &e.to_string())]),
                    ))
                })?;
                if !s.is_empty() {
                    out.push(PathBuf::from(s));
                }
            }
        }
    } else {
        let text = std::str::from_utf8(raw_bytes).map_err(|e| {
            miette::Report::new(CliExitError::usage(
                "invalid_paths_encoding",
                cli_tr_fmt("cli.mod.paths_must_be_utf8", &[("error", &e.to_string())]),
            ))
        })?;
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if !trimmed.is_empty() {
                out.push(PathBuf::from(trimmed));
            }
        }
    }
    Ok(out)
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

        // Alt+x and Super+x must be ignored so shortcuts never leak into passwords
        buf.zeroize();
        stderr.clear();
        assert_eq!(
            handle_password_key_event(
                key(KeyCode::Char('x'), KeyModifiers::ALT),
                &mut buf,
                &mut stderr
            )
            .expect("alt+x"),
            PromptStep::Continue
        );
        assert_eq!(
            handle_password_key_event(
                key(KeyCode::Char('v'), KeyModifiers::SUPER),
                &mut buf,
                &mut stderr
            )
            .expect("super+v"),
            PromptStep::Continue
        );
        assert!(buf.is_empty());
        assert!(stderr.is_empty());
    }

    #[test]
    fn read_password_from_reader_enforces_64kib_cap() {
        let ok_input = format!("{}\n", "a".repeat(MAX_STDIN_PASSWORD_BYTES as usize));
        let pw = read_password_from_reader(std::io::Cursor::new(ok_input.as_bytes()))
            .expect("exact 64 KiB password must be accepted");
        assert_eq!(pw.expose().len(), MAX_STDIN_PASSWORD_BYTES as usize);

        let too_big = format!("{}\n", "b".repeat(MAX_STDIN_PASSWORD_BYTES as usize + 1));
        let err = read_password_from_reader(std::io::Cursor::new(too_big.as_bytes()))
            .expect_err("password >64 KiB must be rejected");
        let cli_err = err
            .downcast_ref::<crate::output::CliExitError>()
            .expect("expected CliExitError");
        assert_eq!(cli_err.code, "password_too_long");
    }

    #[test]
    fn trim_line_endings_strips_crlf() {
        let mut s = Zeroizing::new("hunter2\r\n".to_string());
        trim_trailing_line_endings(&mut s);
        assert_eq!(s.as_str(), "hunter2");
    }
}
