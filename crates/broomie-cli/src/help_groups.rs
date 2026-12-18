//! Grouped top-level `broomie --help` listing.
//!
//! clap 4 has no per-subcommand help heading, so the root help template replaces the flat
//! `Commands:` block with a listing generated from [`COMMAND_GROUPS`]. Every subcommand's
//! description is still read from its clap `about`, so docs cannot drift, and the unit tests
//! below assert that every visible top-level subcommand appears in exactly one group.

use clap::{Command, CommandFactory};

use crate::cli::Cli;

/// Ordered top-level subcommand groups rendered by `broomie --help` and `broomie help`.
pub(crate) const COMMAND_GROUPS: &[(&str, &[&str])] = &[
    (
        "Clean & Storage",
        &[
            "care",
            "scan",
            "clean",
            "plan",
            "dev",
            "hygiene",
            "hygiene-deep",
            "installers",
            "analyze",
            "dupes",
            "disk",
            "cloud",
            "forecast",
            "pools",
            "analytics",
        ],
    ),
    (
        "Apps & Tune",
        &[
            "uninstall",
            "startup",
            "autostart",
            "optimize",
            "slim",
            "sleep",
            "probalance",
            "outdated",
            "upgrade",
            "bundle",
            "update",
        ],
    ),
    (
        "Safety & Recovery",
        &[
            "vault",
            "recover",
            "history",
            "backups",
            "smart",
            "quarantine",
            "audit",
            "privacy",
            "extensions",
            "permissions",
            "touchid",
            "scrub",
            "sanitize",
        ],
    ),
    (
        "Monitor & AI Agents",
        &[
            "status",
            "monitor",
            "telemetry",
            "network",
            "forensics",
            "explain",
            "report",
            "radar",
            "sentinel",
            "agents",
            "skill",
        ],
    ),
    (
        "Homelab & Fleet",
        &[
            "fleet",
            "daemon",
            "helper",
            "mcp",
            "sandbox-run",
            "mcp-guard",
            "secret-run",
        ],
    ),
    (
        "Policy & Automation",
        &["policy", "envelope", "triggers", "rules", "ci-clean"],
    ),
    (
        "System & Config",
        &[
            "doctor",
            "config",
            "diagnostics",
            "datasets",
            "integrations",
            "completions",
            "manpage",
            "help",
        ],
    ),
];

/// About text clap uses for its auto-generated `help` subcommand.
const HELP_SUBCOMMAND_ABOUT: &str = "Print this message or the help of the given subcommand(s)";

/// Returns the root [`Command`] with the grouped help template applied.
pub(crate) fn grouped_command() -> Command {
    apply_grouped_help(Cli::command())
}

/// Replaces the flat `Commands:` block of `cmd`'s root help with the grouped listing.
pub(crate) fn apply_grouped_help(cmd: Command) -> Command {
    let listing = render_grouped_listing(&cmd);
    let header = cmd.get_styles().get_header();
    let template = format!(
        "{{before-help}}{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{listing}\n{}Options:{}\n{{options}}{{after-help}}",
        header.render(),
        header.render_reset(),
    );
    cmd.help_template(template)
}

/// Renders the grouped subcommand listing (one styled heading per group, aligned names).
pub(crate) fn render_grouped_listing(cmd: &Command) -> String {
    let styles = cmd.get_styles();
    let header = styles.get_header();
    let literal = styles.get_literal();
    let width = COMMAND_GROUPS
        .iter()
        .flat_map(|(_, names)| names.iter())
        .map(|name| name.chars().count())
        .max()
        .unwrap_or(0);

    let mut out = String::new();
    for (idx, (heading, names)) in COMMAND_GROUPS.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "{}{heading}:{}\n",
            header.render(),
            header.render_reset()
        ));
        for &name in *names {
            let about = subcommand_about(cmd, name);
            let pad = width.saturating_sub(name.chars().count());
            out.push_str(&format!(
                "  {}{name}{}{:pad$}  {about}\n",
                literal.render(),
                literal.render_reset(),
                "",
            ));
        }
    }
    // clap's template parser treats `{tag}` as a placeholder; braces never appear in abouts.
    out.replace(['{', '}'], "")
}

fn subcommand_about(cmd: &Command, name: &str) -> String {
    if name == "help" {
        return HELP_SUBCOMMAND_ABOUT.to_string();
    }
    cmd.find_subcommand(name)
        .and_then(|sub| sub.get_about())
        .map(ToString::to_string)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn visible_top_level_names() -> Vec<String> {
        let mut cmd = Cli::command();
        cmd.build();
        cmd.get_subcommands()
            .filter(|sub| !sub.is_hide_set())
            .map(|sub| sub.get_name().to_string())
            .collect()
    }

    #[test]
    fn every_visible_subcommand_is_in_exactly_one_group() {
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, names) in COMMAND_GROUPS {
            for name in *names {
                *seen.entry(name).or_default() += 1;
            }
        }
        let duplicates: Vec<_> = seen.iter().filter(|(_, n)| **n > 1).collect();
        assert!(duplicates.is_empty(), "grouped twice: {duplicates:?}");

        let visible = visible_top_level_names();
        let missing: Vec<_> = visible
            .iter()
            .filter(|name| !seen.contains_key(name.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "add these subcommands to COMMAND_GROUPS in help_groups.rs: {missing:?}"
        );
        let stale: Vec<_> = seen
            .keys()
            .filter(|name| !visible.iter().any(|v| v == *name))
            .collect();
        assert!(
            stale.is_empty(),
            "COMMAND_GROUPS lists unknown subcommands: {stale:?}"
        );
    }

    #[test]
    fn group_count_and_headings_are_stable() {
        assert!((6..=7).contains(&COMMAND_GROUPS.len()));
        for (heading, names) in COMMAND_GROUPS {
            assert!(!heading.is_empty());
            assert!(!names.is_empty(), "group {heading} is empty");
        }
    }

    #[test]
    fn root_help_renders_every_group_and_subcommand_with_about() {
        let mut cmd = grouped_command();
        let help = cmd.render_help().to_string();
        assert!(
            !help.contains("\nCommands:\n"),
            "flat Commands block must be replaced"
        );
        assert!(help.contains("Usage:"));
        assert!(help.contains("Options:"));
        assert!(help.contains("--json"));
        let mut last_pos = 0;
        for (heading, names) in COMMAND_GROUPS {
            let pos = help
                .find(&format!("{heading}:"))
                .unwrap_or_else(|| panic!("missing heading {heading}"));
            assert!(pos >= last_pos, "group {heading} rendered out of order");
            last_pos = pos;
            for name in *names {
                let line = help
                    .lines()
                    .find(|line| line.split_whitespace().next() == Some(*name))
                    .unwrap_or_else(|| panic!("missing subcommand row {name}"));
                assert!(
                    line.split_whitespace().count() > 1,
                    "subcommand {name} rendered without description"
                );
            }
        }
    }

    #[test]
    fn grouped_template_is_backward_compatible_for_parsing() {
        for argv in [
            vec!["broomie", "doctor"],
            vec!["broomie", "--json", "agents", "quotas"],
            vec!["broomie", "agents", "firewall"],
            vec!["broomie", "ci-clean", "--target-free-gb", "10"],
            vec!["broomie", "hygiene-deep", "--help"],
        ] {
            let res = grouped_command().try_get_matches_from(&argv);
            match res {
                Ok(_) => {}
                Err(err) => assert_eq!(
                    err.kind(),
                    clap::error::ErrorKind::DisplayHelp,
                    "{argv:?}: {err}"
                ),
            }
        }
    }

    #[test]
    fn subcommand_help_keeps_default_template() {
        let mut cmd = grouped_command();
        cmd.build();
        let agents = cmd
            .find_subcommand_mut("agents")
            .expect("agents subcommand");
        let help = agents.render_help().to_string();
        assert!(
            help.contains("Commands:"),
            "subcommand help stays flat: {help}"
        );
        assert!(help.contains("firewall"));
    }
}
