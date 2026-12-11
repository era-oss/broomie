use std::collections::HashSet;
use std::io::Write;

use clap::{Arg, Command, CommandFactory};
use miette::IntoDiagnostic;

use crate::cli::Cli;

/// Escapes plain text for `man(1)` roff output without introducing non-deterministic data.
fn escape_roff(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (line_idx, line) in raw.lines().enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_end();
        if trimmed.starts_with('.') || trimmed.starts_with('\'') {
            out.push_str(r"\&");
        }
        for ch in trimmed.chars() {
            match ch {
                '\\' => out.push_str(r"\\"),
                '-' => out.push_str(r"\-"),
                '×' => out.push_str(r"\(mu"),
                '—' => out.push_str(r"\(em"),
                '–' => out.push_str(r"\(en"),
                '•' => out.push_str(r"\(bu"),
                c if !c.is_ascii() => out.push_str(&format!(r"\[u{:04X}]", c as u32)),
                _ => out.push(ch),
            }
        }
    }
    out
}

fn push_line(out: &mut String, line: &str) {
    out.push_str(line);
    out.push('\n');
}

fn format_arg_spec(arg: &Arg) -> String {
    let mut parts = Vec::new();
    if let Some(short) = arg.get_short() {
        parts.push(format!(r"\fB\-{short}\fR"));
    }
    if let Some(long) = arg.get_long() {
        parts.push(format!(r"\fB\-\-{}\fR", escape_roff(long)));
    }
    if parts.is_empty() {
        let name = arg
            .get_value_names()
            .and_then(|vals| vals.first())
            .map(|v| v.as_str().to_string())
            .unwrap_or_else(|| arg.get_id().as_str().to_ascii_uppercase());
        return format!(r"\fI{}\fR", escape_roff(&name));
    }

    let mut spec = parts.join(", ");
    if arg.get_action().takes_values() {
        let value_names: Vec<String> = arg
            .get_value_names()
            .filter(|vals| !vals.is_empty())
            .map(|vals| vals.iter().map(|v| v.as_str().to_string()).collect())
            .unwrap_or_else(|| vec![arg.get_id().as_str().to_ascii_uppercase()]);
        let joined = value_names
            .iter()
            .map(|v| format!(r"\fI{}\fR", escape_roff(v)))
            .collect::<Vec<_>>()
            .join(" ");
        let is_optional = arg
            .get_num_args()
            .is_some_and(|range| range.min_values() == 0 && range.takes_values());
        spec.push(' ');
        if is_optional {
            spec.push_str(&format!("[{joined}]"));
        } else {
            spec.push_str(&joined);
        }
    }
    spec
}

fn render_options_section(cmd: &Command, out: &mut String) {
    push_line(out, ".SH OPTIONS");
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        let spec = format_arg_spec(arg);
        let help = arg
            .get_long_help()
            .or_else(|| arg.get_help())
            .map(|h| escape_roff(&h.to_string()))
            .unwrap_or_default();
        push_line(out, ".TP");
        push_line(out, &spec);
        if !help.is_empty() {
            push_line(out, &help);
        }
    }
}

fn render_subcommand_recursive(
    prefix: &str,
    sub: &Command,
    inherited_globals: &HashSet<String>,
    out: &mut String,
) {
    if sub.is_hide_set() || sub.get_name() == "help" {
        return;
    }
    let full_name = format!("{prefix} {}", sub.get_name());
    let escaped_full = escape_roff(&full_name);
    let about = sub
        .get_long_about()
        .or_else(|| sub.get_about())
        .map(|a| escape_roff(&a.to_string()))
        .unwrap_or_default();

    push_line(out, ".TP");
    push_line(out, &format!(r"\fB{escaped_full}\fR"));
    if !about.is_empty() {
        push_line(out, &about);
    }

    let args: Vec<&Arg> = sub
        .get_arguments()
        .filter(|arg| {
            !arg.is_hide_set()
                && !inherited_globals.contains(arg.get_id().as_str())
                && !matches!(arg.get_id().as_str(), "help" | "version")
        })
        .collect();
    if !args.is_empty() {
        push_line(out, ".RS");
        for arg in args {
            let spec = format_arg_spec(arg);
            let help = arg
                .get_long_help()
                .or_else(|| arg.get_help())
                .map(|h| escape_roff(&h.to_string()))
                .unwrap_or_default();
            push_line(out, ".TP");
            push_line(out, &spec);
            if !help.is_empty() {
                push_line(out, &help);
            }
        }
        push_line(out, ".RE");
    }

    let nested: Vec<&Command> = sub
        .get_subcommands()
        .filter(|child| !child.is_hide_set() && child.get_name() != "help")
        .collect();
    if !nested.is_empty() {
        let mut child_inherited = inherited_globals.clone();
        for arg in sub.get_arguments() {
            if arg.is_global_set() {
                child_inherited.insert(arg.get_id().as_str().to_string());
            }
        }
        push_line(out, ".RS");
        for child in nested {
            render_subcommand_recursive(&full_name, child, &child_inherited, out);
        }
        push_line(out, ".RE");
    }
}

fn render_commands_section(cmd: &Command, out: &mut String) {
    let top_level_globals: HashSet<String> = cmd
        .get_arguments()
        .filter(|arg| arg.is_global_set())
        .map(|arg| arg.get_id().as_str().to_string())
        .collect();
    push_line(out, ".SH COMMANDS");
    for sub in cmd.get_subcommands() {
        render_subcommand_recursive("broomie", sub, &top_level_globals, out);
    }
}

/// Renders the deterministic `man(1)` roff document for `broomie`.
pub fn render_manpage_roff() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut cmd = Cli::command();
    cmd.build();
    let about = cmd.get_about().map(|a| a.to_string()).unwrap_or_else(|| {
        "Cross-platform system/dev cleaner, resource monitor, agent reaper, and junk radar"
            .to_string()
    });

    let mut out = String::with_capacity(16 * 1024);
    push_line(
        &mut out,
        r#".\" Generated deterministically by `broomie manpage`"#,
    );
    push_line(
        &mut out,
        &format!(".TH BROOMIE 1 \"\" \"broomie {version}\" \"User Commands\""),
    );

    push_line(&mut out, ".SH NAME");
    push_line(&mut out, &format!(r"broomie \- {}", escape_roff(&about)));

    push_line(&mut out, ".SH SYNOPSIS");
    push_line(&mut out, ".B broomie");
    push_line(&mut out, r"[\fIOPTIONS\fR] [\fICOMMAND\fR]");

    push_line(&mut out, ".SH DESCRIPTION");
    push_line(
        &mut out,
        "\\fBbroomie\\fR is a cross\\-platform system and developer\\-cache cleaner, \
live resource monitor, coding\\-agent process reaper, disk space analyzer, \
read\\-only data recovery toolkit, and read\\-only Model Context Protocol (MCP) server.",
    );
    push_line(&mut out, ".PP");
    push_line(
        &mut out,
        "Invoking \\fBbroomie\\fR with no subcommand launches the interactive terminal user interface (TUI). \
Destructive cleanup operations default to moving files to the OS Trash through \\fISafetyGuard\\fR \
unless \\fB\\-\\-permanent\\fR or \\fB\\-\\-shred\\fR is explicitly specified.",
    );

    render_options_section(&cmd, &mut out);
    render_commands_section(&cmd, &mut out);

    push_line(&mut out, ".SH \"EXIT STATUS\"");
    push_line(
        &mut out,
        "When \\fB\\-\\-json\\fR is active and a command fails, \\fBbroomie\\fR writes a JSON error envelope \
\\fB{\"error\":\"...\",\"code\":\"...\",\"exit_code\":N}\\fR to stderr and exits with one of the following semantic codes:",
    );
    for (code, desc) in [
        (
            "0",
            "Command succeeded (or dry\\-run/check completed with no blocking findings).",
        ),
        (
            "1",
            "Runtime, I/O, safety, elevation, or daemon communication failure.",
        ),
        (
            "2",
            "CLI usage error, argument parse error, or missing required interactive confirmation flags.",
        ),
        (
            "3",
            "Check, audit, bundle verification, config validation, or outdated check found actionable findings/drift.",
        ),
        (
            "4",
            "Operation was explicitly cancelled by the user or confirmation was declined.",
        ),
        (
            "5",
            "Target entity, snapshot, job ID, session, or file was not found.",
        ),
    ] {
        push_line(&mut out, ".TP");
        push_line(&mut out, &format!(r"\fB{code}\fR"));
        push_line(&mut out, desc);
    }

    push_line(&mut out, ".SH ENVIRONMENT");
    for (var, desc) in [
        (
            "NO_COLOR",
            "When set to a non\\-empty value, disables ANSI colors on stdout/stderr (equivalent to \\fB\\-\\-no\\-color\\fR).",
        ),
        (
            "BROOMIE_HOME",
            "Overrides the base directory used to resolve Broomie configuration, data, cache, and state paths.",
        ),
        (
            "BROOMIE_NO_DAEMON",
            "When set to a truthy value (1, true, yes), bypasses the background daemon and runs directly in\\-process.",
        ),
        (
            "BROOMIE_DAEMON_SOCKET",
            "Overrides the Unix domain socket or Windows named pipe path used to reach the background daemon.",
        ),
        (
            "BROOMIE_NO_UPDATE_CHECK",
            "Disables background CLI update checks and stderr update notices when set to a truthy value.",
        ),
        (
            "BROOMIE_HELPER_SOCKET",
            "Overrides the socket or named pipe endpoint for the optional minimal\\-privilege broomie\\-helper service.",
        ),
        (
            "RUST_LOG",
            "Controls tracing log verbosity written to the log file or stderr.",
        ),
    ] {
        push_line(&mut out, ".TP");
        push_line(&mut out, &format!(r"\fB{var}\fR"));
        push_line(&mut out, desc);
    }

    push_line(&mut out, ".SH FILES");
    for (path, desc) in [
        (
            r"\fI$XDG_CONFIG_HOME/broomie/config.toml\fR",
            "User configuration file (falls back to ~/.config/broomie/config.toml on Linux).",
        ),
        (
            r"\fI$XDG_CONFIG_HOME/broomie/whitelist\fR",
            "Protected path whitelist evaluated by SafetyGuard before any clean operation.",
        ),
        (
            r"\fI$XDG_DATA_HOME/broomie/telemetry.db\fR",
            "SQLite telemetry, Junk Radar snapshots, Smart Care history, and recovery session state.",
        ),
        (
            r"\fI$XDG_STATE_HOME/broomie/operations.log\fR",
            "Append\\-only audit log of cleanup and optimization operations.",
        ),
        (
            r"\fI$XDG_STATE_HOME/broomie/broomie.log\fR",
            "Diagnostic log file emitted by the CLI and background daemon.",
        ),
    ] {
        push_line(&mut out, ".TP");
        push_line(&mut out, path);
        push_line(&mut out, desc);
    }

    push_line(&mut out, ".SH \"SEE ALSO\"");
    push_line(
        &mut out,
        "\\fBbroomie completions\\fR, \\fBbroomie doctor\\fR, \\fBbroomie mcp\\fR, \
\\fBbroomie\\-gui\\fR(1)",
    );

    push_line(&mut out, ".SH LICENSE");
    push_line(
        &mut out,
        "Licensed under the GNU General Public License v3.0 only (GPL\\-3.0\\-only).",
    );

    out
}

/// Writes the deterministic `man(1)` roff document to `out`.
pub fn write_manpage(out: &mut dyn Write) -> miette::Result<()> {
    let roff = render_manpage_roff();
    out.write_all(roff.as_bytes()).into_diagnostic()?;
    out.flush().into_diagnostic()?;
    Ok(())
}
