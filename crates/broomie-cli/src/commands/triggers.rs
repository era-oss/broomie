use std::io::Write;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use broomie_core::monitor::{
    TriggerActionKind, TriggerAlertEvent, TriggerComparator, TriggerMetric,
};
use broomie_core::storage::TriggerRuleRecord;
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;

use crate::cli::{TriggersArgs, TriggersSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, format_number, pad_display, write_json};

fn trigger_action_kind_label(kind: TriggerActionKind) -> &'static str {
    match kind {
        TriggerActionKind::OsNotification => cli_tr("cli.triggers.action_os_notification"),
        TriggerActionKind::DryRunCleanPreview => cli_tr("cli.triggers.action_dry_run_preview"),
        TriggerActionKind::SuggestAppSleep => cli_tr("cli.triggers.action_suggest_sleep"),
        TriggerActionKind::ProBalanceRestrain => cli_tr("cli.triggers.action_probalance"),
        TriggerActionKind::Hook => cli_tr("cli.triggers.action_hook"),
        TriggerActionKind::Webhook => cli_tr("cli.triggers.action_webhook"),
    }
}

#[derive(Debug, Clone, Serialize)]
struct TriggersDryRunOutput {
    dry_run: bool,
    action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<TriggerRuleRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    removed_id: Option<String>,
}

/// Dispatches `broomie triggers <list|evaluate|add|remove>`.
pub async fn run_triggers(
    args: TriggersArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        TriggersSubcommand::List => run_triggers_list(json, backend, out).await,
        TriggersSubcommand::Evaluate => run_triggers_evaluate(json, backend, out).await,
        TriggersSubcommand::Add {
            id,
            name,
            metric,
            comparator,
            threshold,
            sustained_secs,
            action,
            target,
            cooldown_secs,
            disabled,
            dry_run,
            yes,
        } => {
            run_triggers_add(
                id,
                name,
                metric,
                comparator,
                threshold,
                sustained_secs,
                action,
                target,
                cooldown_secs,
                disabled,
                dry_run,
                yes,
                json,
                backend,
                confirm,
                out,
            )
            .await
        }
        TriggersSubcommand::Remove { id, dry_run, yes } => {
            run_triggers_remove(id, dry_run, yes, json, backend, confirm, out).await
        }
    }
}

async fn run_triggers_list(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::ListTriggerRules).await?;
    let rules = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TriggerRulesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "TriggerRulesReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &rules);
    }

    write_trigger_rules_human(out, &rules, cli_tr("cli.triggers.list_heading"))
}

async fn run_triggers_evaluate(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::EvaluateTriggersNow).await?;
    let alerts = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TriggersEvaluated(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "TriggersEvaluated")],
                )
            )
        })?;

    if json {
        return write_json(out, &alerts);
    }

    write_trigger_alerts_human(out, &alerts)
}

#[allow(clippy::too_many_arguments)]
async fn run_triggers_add(
    id: Option<String>,
    name: String,
    raw_metric: String,
    raw_comparator: String,
    threshold_value: f64,
    sustained_secs: u64,
    raw_action: String,
    action_target: Option<String>,
    cooldown_secs: u64,
    disabled: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if name.trim().is_empty() {
        return Err(miette!("{}", cli_tr("cli.triggers.empty_name")));
    }
    if !threshold_value.is_finite() {
        return Err(miette!("{}", cli_tr("cli.triggers.invalid_threshold")));
    }
    let metric = TriggerMetric::from_str_id(&raw_metric).ok_or_else(|| {
        miette!(
            "{}",
            cli_tr_fmt("cli.triggers.unknown_metric", &[("value", &raw_metric)])
        )
    })?;
    let comparator = TriggerComparator::from_str_id(&raw_comparator).ok_or_else(|| {
        miette!(
            "{}",
            cli_tr_fmt(
                "cli.triggers.unknown_comparator",
                &[("value", &raw_comparator)],
            )
        )
    })?;
    let action_kind = TriggerActionKind::from_str_id(&raw_action).ok_or_else(|| {
        miette!(
            "{}",
            cli_tr_fmt("cli.triggers.unknown_action", &[("value", &raw_action)])
        )
    })?;

    let now_ms = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0),
    )
    .unwrap_or(i64::MAX);

    let rule_id = match id {
        Some(custom) => {
            let trimmed = custom.trim().to_string();
            if trimmed.is_empty() {
                return Err(miette!("{}", cli_tr("cli.triggers.empty_id")));
            }
            trimmed
        }
        None => format!("trig-{now_ms}"),
    };

    let rule = TriggerRuleRecord {
        id: rule_id,
        name: name.trim().to_string(),
        enabled: !disabled,
        metric: metric.as_str().to_string(),
        comparator: comparator.as_str().to_string(),
        threshold_value,
        sustained_secs,
        action_kind: action_kind.as_str().to_string(),
        action_target,
        cooldown_secs,
        last_triggered_ms: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };

    if dry_run {
        if json {
            return write_json(
                out,
                &TriggersDryRunOutput {
                    dry_run: true,
                    action: "upsert".to_string(),
                    rule: Some(rule),
                    removed_id: None,
                },
            );
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.triggers.dry_run_add",
                &[
                    ("id", &rule.id),
                    ("metric", &rule.metric),
                    ("cmp", &rule.comparator),
                    ("thresh", &rule.threshold_value.to_string()),
                    ("sust", &rule.sustained_secs.to_string()),
                    ("action", &rule.action_kind),
                ],
            )
        )
        .into_diagnostic()?;
        return Ok(());
    }

    if !yes
        && !confirm.confirm_optional_non_tty(
            &cli_tr_fmt(
                "cli.triggers.add_prompt",
                &[("name", &rule.name), ("id", &rule.id)],
            ),
            cli_tr("cli.triggers.add_action"),
        )?
    {
        return Err(CliExitError::cancelled(cli_tr("cli.triggers.add_aborted")).into());
    }

    let events = run_command(backend, CoreCommand::UpsertTriggerRule { rule }).await?;
    let rules = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TriggerRulesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "TriggerRulesReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &rules);
    }

    write_trigger_rules_human(out, &rules, cli_tr("cli.triggers.updated_heading"))
}

async fn run_triggers_remove(
    id: String,
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if dry_run {
        if json {
            return write_json(
                out,
                &TriggersDryRunOutput {
                    dry_run: true,
                    action: "remove".to_string(),
                    rule: None,
                    removed_id: Some(id),
                },
            );
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.triggers.dry_run_remove", &[("id", &id)])
        )
        .into_diagnostic()?;
        return Ok(());
    }

    if !yes
        && !confirm.confirm_optional_non_tty(
            &cli_tr_fmt("cli.triggers.remove_prompt", &[("id", &id)]),
            cli_tr("cli.triggers.remove_action"),
        )?
    {
        return Err(CliExitError::cancelled(cli_tr("cli.triggers.remove_aborted")).into());
    }

    let events = run_command(backend, CoreCommand::DeleteTriggerRule { id }).await?;
    let rules = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TriggerRulesReady(list) => Some(list),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "TriggerRulesReady")],
                )
            )
        })?;

    if json {
        return write_json(out, &rules);
    }

    write_trigger_rules_human(out, &rules, cli_tr("cli.triggers.remaining_heading"))
}

fn write_trigger_rules_human(
    out: &mut dyn Write,
    rules: &[TriggerRuleRecord],
    heading: &str,
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.triggers.heading_count",
            &[("heading", heading), ("count", &format_number(rules.len())),],
        )
    )
    .into_diagnostic()?;
    if rules.is_empty() {
        writeln!(out, "{}", cli_tr("cli.triggers.empty")).into_diagnostic()?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} {} {} {} {:>9} {:>7}  {}",
        pad_display(cli_tr("cli.triggers.col_id"), 22),
        pad_display(cli_tr("cli.triggers.col_name"), 20),
        pad_display(cli_tr("cli.triggers.col_state"), 10),
        pad_display(cli_tr("cli.triggers.col_metric"), 18),
        pad_display(cli_tr("cli.triggers.col_cmp"), 7),
        cli_tr("cli.triggers.col_thresh"),
        cli_tr("cli.triggers.col_sust"),
        cli_tr("cli.triggers.col_action"),
    )
    .into_diagnostic()?;
    for r in rules {
        let target_suffix = r
            .action_target
            .as_deref()
            .map(|t| format!(" ({t})"))
            .unwrap_or_default();
        writeln!(
            out,
            "{} {} {} {} {} {:>9.2} {:>7}  {}{}",
            pad_display(&r.id, 22),
            pad_display(&r.name, 20),
            pad_display(
                if r.enabled {
                    cli_tr("cli.common.enabled")
                } else {
                    cli_tr("cli.common.disabled")
                },
                10,
            ),
            pad_display(&r.metric, 18),
            pad_display(&r.comparator, 7),
            r.threshold_value,
            r.sustained_secs,
            r.action_kind,
            target_suffix
        )
        .into_diagnostic()?;
    }
    Ok(())
}

fn write_trigger_alerts_human(
    out: &mut dyn Write,
    alerts: &[TriggerAlertEvent],
) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.triggers.alerts_header",
            &[("count", &format_number(alerts.len()))],
        )
    )
    .into_diagnostic()?;
    if alerts.is_empty() {
        writeln!(out, "{}", cli_tr("cli.triggers.alerts_empty")).into_diagnostic()?;
        return Ok(());
    }

    for alert in alerts {
        writeln!(
            out,
            "  [{}] {} ({} {} {:.2}, observed {:.2}) -> {}: {}",
            alert.rule_id,
            alert.rule_name,
            alert.metric,
            alert.comparator,
            alert.threshold_value,
            alert.observed_value,
            trigger_action_kind_label(alert.action_kind),
            alert.detail
        )
        .into_diagnostic()?;
    }
    Ok(())
}
