use std::io::Write;
use std::sync::Arc;

use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, McpClientKind, McpClientSelection, McpInstallOutcome,
    McpInstallReport, McpInstallRequest,
};
use miette::miette;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::cli::{
    McpClientArg, McpInstallArgs, McpProfileArg, McpServeArgs, McpSubcommand, McpTransportArg,
};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, write_json};

fn to_mcp_profile(arg: McpProfileArg) -> broomie_mcp::McpProfile {
    match arg {
        McpProfileArg::Core => broomie_mcp::McpProfile::Core,
        McpProfileArg::Dev => broomie_mcp::McpProfile::Dev,
        McpProfileArg::Security => broomie_mcp::McpProfile::Security,
        McpProfileArg::Recovery => broomie_mcp::McpProfile::Recovery,
        McpProfileArg::Full => broomie_mcp::McpProfile::Full,
    }
}

fn to_client_selection(arg: McpClientArg) -> McpClientSelection {
    match arg {
        McpClientArg::All => McpClientSelection::All,
        McpClientArg::Claude => McpClientSelection::Client(McpClientKind::Claude),
        McpClientArg::Cursor => McpClientSelection::Client(McpClientKind::Cursor),
        McpClientArg::Codex => McpClientSelection::Client(McpClientKind::Codex),
        McpClientArg::Windsurf => McpClientSelection::Client(McpClientKind::Windsurf),
        McpClientArg::Zed => McpClientSelection::Client(McpClientKind::Zed),
        McpClientArg::Antigravity => McpClientSelection::Client(McpClientKind::Antigravity),
    }
}

fn outcome_label(outcome: McpInstallOutcome) -> &'static str {
    match outcome {
        McpInstallOutcome::WouldInstall => cli_tr("mcp_setup.cli_outcome_would_install"),
        McpInstallOutcome::Installed => cli_tr("mcp_setup.cli_outcome_installed"),
        McpInstallOutcome::Updated => cli_tr("mcp_setup.cli_outcome_updated"),
        McpInstallOutcome::AlreadyUpToDate => cli_tr("mcp_setup.cli_outcome_up_to_date"),
        McpInstallOutcome::WouldUninstall => cli_tr("mcp_setup.cli_outcome_would_uninstall"),
        McpInstallOutcome::Uninstalled => cli_tr("mcp_setup.cli_outcome_uninstalled"),
        McpInstallOutcome::NotConfigured => cli_tr("mcp_setup.cli_outcome_not_configured"),
        McpInstallOutcome::SkippedNotDetected => cli_tr("mcp_setup.cli_outcome_skipped"),
    }
}

/// Dispatches `broomie mcp` (stdio / Streamable HTTP server or `install` subcommand).
pub async fn run_mcp(
    args: McpServeArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if let Some(sub) = args.command {
        return match sub {
            McpSubcommand::Install(install_args) => {
                run_mcp_install(install_args, json, backend, out).await
            }
        };
    }

    let profile = to_mcp_profile(args.profile);
    match args.transport {
        McpTransportArg::Stdio => {
            let mut opts = broomie_mcp::McpServerOptions::from_env();
            opts.execution.profile = profile;
            broomie_mcp::run_stdio_server_with_options(Arc::clone(backend), opts)
                .await
                .map_err(|e| miette!("{e}"))
        }
        McpTransportArg::StreamableHttp => {
            let bind_addr = args
                .bind
                .trim()
                .parse::<std::net::SocketAddr>()
                .map_err(|err| {
                    CliExitError::usage(
                        "invalid_mcp_bind",
                        cli_tr_fmt(
                            "cli.mcp.invalid_bind",
                            &[("bind", &args.bind), ("err", &err.to_string())],
                        ),
                    )
                })?;
            let mut http_cfg = broomie_mcp::StreamableHttpConfig::from_env(
                bind_addr,
                &args.bearer_token_env,
                args.allowed_origins,
            )
            .map_err(|e| miette!("{e}"))?;
            http_cfg.server_options.execution.profile = profile;
            broomie_mcp::run_streamable_http_server(Arc::clone(backend), http_cfg)
                .await
                .map_err(|e| miette!("{e}"))
        }
    }
}

async fn run_mcp_install(
    args: McpInstallArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile = to_mcp_profile(args.profile).as_str().to_string();
    let request = McpInstallRequest {
        selection: to_client_selection(args.client),
        profile,
        dry_run: args.dry_run,
        uninstall: args.uninstall,
        command_override: None,
    };

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::InstallMcpClientConfigs { request },
            tx,
            CancellationToken::new(),
        )
        .await
        .map_err(|e| miette!("{e}"))?;

    let mut report: Option<McpInstallReport> = None;
    while let Some(ev) = rx.recv().await {
        if let CoreEvent::McpClientConfigsInstalled(rep) = ev {
            report = Some(*rep);
        }
    }
    let report = report.ok_or_else(|| miette!("missing McpClientConfigsInstalled event"))?;

    if json {
        return write_json(out, &report);
    }

    let mode_tag = if report.dry_run {
        cli_tr("cli.common.dry_run_tag")
    } else {
        ""
    };
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "mcp_setup.cli_header",
            &[
                ("mode_tag", mode_tag),
                ("profile", &report.profile),
                ("command", &report.command),
            ],
        )
    )
    .map_err(|e| miette!("{e}"))?;
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "mcp_setup.cli_backup_dir",
            &[("path", &report.backup_dir.display().to_string())],
        )
    )
    .map_err(|e| miette!("{e}"))?;

    for t in &report.targets {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "mcp_setup.cli_target_line",
                &[
                    ("outcome", outcome_label(t.outcome)),
                    ("client", &t.display_name),
                    ("path", &t.config_path.display().to_string()),
                ],
            )
        )
        .map_err(|e| miette!("{e}"))?;
        if let Some(backup) = &t.backup_path {
            let kind = if t.used_cow_backup {
                cli_tr("mcp_setup.cli_cow_kind")
            } else {
                cli_tr("mcp_setup.cli_copy_kind")
            };
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "mcp_setup.cli_backup_note",
                    &[("path", &backup.display().to_string()), ("kind", kind)],
                )
            )
            .map_err(|e| miette!("{e}"))?;
        }
        if let Some(snippet) = &t.preview_snippet {
            for line in snippet.lines() {
                writeln!(out, "    {line}").map_err(|e| miette!("{e}"))?;
            }
        }
    }

    Ok(())
}
