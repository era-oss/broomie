use broomie_core::{McpGuardOptions, run_mcp_guard};
use miette::IntoDiagnostic;

use crate::cli::McpGuardArgs;

/// Runs `broomie mcp-guard` inline stdio security proxy around a third-party MCP server.
pub fn run_mcp_guard_cli(args: McpGuardArgs) -> miette::Result<i32> {
    let opts = McpGuardOptions {
        pin_id: args.pin,
        pin_file: args.pin_file,
        block_toxic_flow: args.block_toxic_flow,
        audit: args.audit,
        dry_run: args.dry_run,
        command: args.command,
        telemetry_db_path: None,
    };
    let report = run_mcp_guard(opts).into_diagnostic()?;
    Ok(report.exit_code)
}
