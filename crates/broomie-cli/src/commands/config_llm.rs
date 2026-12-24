use std::io::Write;
use std::sync::Arc;

use broomie_core::config::BROOMIE_KEYCHAIN_SERVICE;
use broomie_core::platform::{KeychainBackend, OsKeychainBackend};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, LLM_PRESETS, LlmAuthKind, LlmModelDescriptor,
    LlmNetworkPolicy, LlmProbeResult, LlmProtocol, delete_profile_api_key, find_llm_preset,
    llm_profile_keychain_account, store_profile_api_key, validate_profile_id,
};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::cli::{ConfigLlmArgs, ConfigLlmSubcommand};
use crate::commands::config::load_effective_config;
use crate::commands::secret_run::validate_env_var_name;
use crate::commands::{PasswordPolicy, run_command};
use crate::output::{CliExitError, cli_tr, cli_tr_fmt, format_number, pad_display, write_json};

#[derive(Debug, Clone, Serialize)]
struct ConfigLlmProfileSummary {
    id: String,
    display_name: String,
    preset_id: Option<String>,
    protocol: LlmProtocol,
    auth_kind: LlmAuthKind,
    endpoint: String,
    model: String,
    network_policy: LlmNetworkPolicy,
    api_key_env: Option<String>,
    key_status: String,
    active: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigLlmListOutput {
    enabled: bool,
    active_profile_id: Option<String>,
    profiles: Vec<ConfigLlmProfileSummary>,
    available_presets: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigLlmProfileMutationOutput {
    action: String,
    enabled: bool,
    active_profile_id: Option<String>,
    profile_id: String,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigLlmSetKeyOutput {
    action: String,
    profile_id: String,
    key_source: String,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigLlmToggleOutput {
    enabled: bool,
    active_profile_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigLlmModelsOutput {
    profile_id: String,
    models: Vec<LlmModelDescriptor>,
}

/// Dispatches `broomie config llm <list|add|set-key|use|enable|disable|models|test|remove>`.
pub async fn run_config_llm(
    args: ConfigLlmArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let keychain = OsKeychainBackend::new();
    run_config_llm_with_keychain(
        args,
        json,
        backend,
        password,
        &keychain,
        |var| std::env::var(var).ok(),
        out,
    )
    .await
}

pub(crate) async fn run_config_llm_with_keychain<F>(
    args: ConfigLlmArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    keychain: &dyn KeychainBackend,
    env_lookup: F,
    out: &mut dyn Write,
) -> miette::Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    match args.command {
        ConfigLlmSubcommand::List => run_llm_list(json, backend, keychain, env_lookup, out).await,
        ConfigLlmSubcommand::Add {
            id,
            preset,
            protocol,
            base_url,
            model,
            api_key_env,
            network_policy,
            set_default,
        } => {
            run_llm_add(
                id,
                preset,
                protocol.map(Into::into),
                base_url,
                model,
                api_key_env,
                network_policy.map(Into::into),
                set_default,
                json,
                backend,
                out,
            )
            .await
        }
        ConfigLlmSubcommand::SetKey {
            id,
            stdin,
            from_env,
            clear,
        } => {
            run_llm_set_key(
                id, stdin, from_env, clear, json, backend, password, keychain, env_lookup, out,
            )
            .await
        }
        ConfigLlmSubcommand::Use { id, enable } => {
            run_llm_use(id, enable, json, backend, out).await
        }
        ConfigLlmSubcommand::Enable => run_llm_toggle(true, json, backend, out).await,
        ConfigLlmSubcommand::Disable => run_llm_toggle(false, json, backend, out).await,
        ConfigLlmSubcommand::Models { id } => run_llm_models(id, json, backend, out).await,
        ConfigLlmSubcommand::Test { id } => run_llm_test(id, json, backend, out).await,
        ConfigLlmSubcommand::Remove { id, keep_key } => {
            run_llm_remove(id, keep_key, json, backend, keychain, out).await
        }
    }
}

fn profile_key_status<F>(
    auth_kind: LlmAuthKind,
    profile_id: &str,
    api_key_env: Option<&str>,
    keychain: &dyn KeychainBackend,
    env_lookup: &F,
) -> String
where
    F: Fn(&str) -> Option<String>,
{
    if auth_kind == LlmAuthKind::None {
        return "none".to_string();
    }
    if keychain.is_available()
        && let Ok(account) = llm_profile_keychain_account(profile_id)
        && matches!(
            keychain.get_secret(BROOMIE_KEYCHAIN_SERVICE, &account),
            Ok(Some(secret)) if !secret.trim().is_empty()
        )
    {
        return "keychain".to_string();
    }
    if let Some(env_name) = api_key_env.map(str::trim).filter(|s| !s.is_empty())
        && env_lookup(env_name).is_some_and(|v| !v.trim().is_empty())
    {
        return "env".to_string();
    }
    "missing".to_string()
}

fn key_status_label(status: &str) -> &'static str {
    match status {
        "none" => cli_tr("cli.llm.key_status_none"),
        "keychain" => cli_tr("cli.llm.key_status_keychain"),
        "env" => cli_tr("cli.llm.key_status_env"),
        _ => cli_tr("cli.llm.key_status_missing"),
    }
}

async fn run_llm_list<F>(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    keychain: &dyn KeychainBackend,
    env_lookup: F,
    out: &mut dyn Write,
) -> miette::Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    let cfg = load_effective_config(backend)?;
    let active_id = cfg
        .llm
        .active_profile()
        .map(|p| p.id.clone())
        .or_else(|| cfg.llm.active_profile_id.clone());

    let profiles: Vec<ConfigLlmProfileSummary> = cfg
        .llm
        .profiles
        .iter()
        .map(|p| {
            let is_active = active_id
                .as_deref()
                .is_some_and(|aid| aid.eq_ignore_ascii_case(&p.id));
            let key_status = profile_key_status(
                p.auth_kind,
                &p.id,
                p.api_key_env.as_deref(),
                keychain,
                &env_lookup,
            );
            ConfigLlmProfileSummary {
                id: p.id.clone(),
                display_name: p.display_name.clone(),
                preset_id: p.preset_id.clone(),
                protocol: p.protocol,
                auth_kind: p.auth_kind,
                endpoint: p.endpoint.clone(),
                model: p.model.clone(),
                network_policy: p.network_policy,
                api_key_env: p.api_key_env.clone(),
                key_status,
                active: is_active,
            }
        })
        .collect();

    let available_presets: Vec<&'static str> = LLM_PRESETS.iter().map(|p| p.id).collect();
    let payload = ConfigLlmListOutput {
        enabled: cfg.llm.enabled,
        active_profile_id: active_id,
        profiles,
        available_presets,
    };

    if json {
        return write_json(out, &payload);
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.llm.list_header",
            &[
                (
                    "enabled",
                    if payload.enabled {
                        cli_tr("cli.common.enabled")
                    } else {
                        cli_tr("cli.common.disabled")
                    },
                ),
                (
                    "active",
                    payload
                        .active_profile_id
                        .as_deref()
                        .unwrap_or_else(|| cli_tr("cli.common.none")),
                ),
                ("count", &format_number(payload.profiles.len())),
            ],
        )
    )
    .into_diagnostic()?;

    if payload.profiles.is_empty() {
        writeln!(out, "{}", cli_tr("cli.llm.list_empty")).into_diagnostic()?;
    } else {
        writeln!(
            out,
            "{} {} {} {} {}",
            pad_display(cli_tr("cli.llm.col_id"), 18),
            pad_display(cli_tr("cli.llm.col_protocol"), 22),
            pad_display(cli_tr("cli.llm.col_model"), 26),
            pad_display(cli_tr("cli.llm.col_key"), 12),
            cli_tr("cli.llm.col_endpoint"),
        )
        .into_diagnostic()?;
        for prof in &payload.profiles {
            let marker = if prof.active { "*" } else { " " };
            let id_col = format!("{marker}{}", prof.id);
            writeln!(
                out,
                "{} {} {} {} {}",
                pad_display(&id_col, 18),
                pad_display(prof.protocol.as_str(), 22),
                pad_display(&prof.model, 26),
                pad_display(key_status_label(&prof.key_status), 12),
                prof.endpoint,
            )
            .into_diagnostic()?;
        }
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.llm.presets_line",
            &[("presets", &payload.available_presets.join(", "))],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_llm_add(
    id: String,
    preset: String,
    protocol: Option<LlmProtocol>,
    base_url: Option<String>,
    model: Option<String>,
    api_key_env: Option<String>,
    network_policy: Option<LlmNetworkPolicy>,
    set_default: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    validate_profile_id(&id)
        .map_err(|e| CliExitError::usage("invalid_llm_profile_id", e.to_string()))?;

    let Some(preset_meta) = find_llm_preset(&preset) else {
        let valid: Vec<&str> = LLM_PRESETS.iter().map(|p| p.id).collect();
        return Err(CliExitError::usage(
            "unknown_llm_preset",
            cli_tr_fmt(
                "cli.llm.unknown_preset",
                &[("preset", &preset), ("available", &valid.join(", "))],
            ),
        )
        .into());
    };

    let mut profile = preset_meta.to_profile(id.clone(), model.as_deref());
    if let Some(proto) = protocol {
        profile.protocol = proto;
    }
    if let Some(url) = base_url {
        let trimmed = url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            return Err(CliExitError::usage(
                "invalid_llm_base_url",
                cli_tr("cli.llm.invalid_base_url"),
            )
            .into());
        }
        profile.endpoint = trimmed.to_string();
    }
    if let Some(env_var) = api_key_env {
        validate_env_var_name(&env_var)?;
        profile.api_key_env = Some(env_var);
    }
    if let Some(np) = network_policy {
        profile.network_policy = np;
    }

    let mut cfg = load_effective_config(backend)?;
    cfg.llm
        .upsert_profile(profile)
        .map_err(|e| CliExitError::usage("invalid_llm_profile", e.to_string()))?;
    if set_default {
        cfg.llm.active_profile_id = Some(id.clone());
    }
    let active_after = cfg.llm.active_profile_id.clone();
    let enabled_after = cfg.llm.enabled;
    run_command(backend, CoreCommand::SaveConfig(Box::new(cfg))).await?;

    let payload = ConfigLlmProfileMutationOutput {
        action: "added".to_string(),
        enabled: enabled_after,
        active_profile_id: active_after,
        profile_id: id.clone(),
    };
    if json {
        return write_json(out, &payload);
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.llm.added_line",
            &[("id", &id), ("preset", preset_meta.id)],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_llm_set_key<F>(
    id: String,
    stdin: bool,
    from_env: Option<String>,
    clear: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    password: &PasswordPolicy,
    keychain: &dyn KeychainBackend,
    env_lookup: F,
    out: &mut dyn Write,
) -> miette::Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    validate_profile_id(&id)
        .map_err(|e| CliExitError::usage("invalid_llm_profile_id", e.to_string()))?;
    let cfg = load_effective_config(backend)?;
    let canonical_id = cfg.llm.profile(&id).map(|p| p.id.clone()).ok_or_else(|| {
        CliExitError::not_found(
            "llm_profile_not_found",
            cli_tr_fmt("cli.llm.profile_not_found", &[("id", &id)]),
        )
    })?;

    if clear {
        delete_profile_api_key(keychain, &canonical_id).map_err(|e| miette!("{e}"))?;
        let payload = ConfigLlmSetKeyOutput {
            action: "cleared".to_string(),
            profile_id: canonical_id.clone(),
            key_source: "none".to_string(),
        };
        if json {
            return write_json(out, &payload);
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.llm.key_cleared", &[("id", &canonical_id)])
        )
        .into_diagnostic()?;
        return Ok(());
    }

    let (secret, key_source): (Zeroizing<String>, &'static str) = if let Some(var_name) = from_env {
        validate_env_var_name(&var_name)?;
        let raw = env_lookup(&var_name).ok_or_else(|| {
            CliExitError::not_found(
                "env_var_missing",
                cli_tr_fmt("cli.llm.env_var_missing", &[("var", &var_name)]),
            )
        })?;
        let wrapped = Zeroizing::new(raw);
        if wrapped.trim().is_empty() {
            return Err(
                CliExitError::usage("empty_api_key", cli_tr("cli.llm.empty_api_key")).into(),
            );
        }
        (wrapped, "env")
    } else if stdin {
        let pwd = password.read_stdin_password()?;
        let wrapped = Zeroizing::new(pwd.expose().trim().to_string());
        if wrapped.is_empty() {
            return Err(
                CliExitError::usage("empty_api_key", cli_tr("cli.llm.empty_api_key")).into(),
            );
        }
        (wrapped, "stdin")
    } else {
        if !password.is_interactive() {
            return Err(CliExitError::usage(
                "llm_key_requires_tty_or_flag",
                cli_tr("cli.llm.key_requires_tty_or_flag"),
            )
            .into());
        }
        let prompt = cli_tr_fmt("cli.llm.prompt_api_key", &[("id", &canonical_id)]);
        let policy = password.clone();
        let pwd = tokio::task::spawn_blocking(move || policy.prompt_password(&prompt))
            .await
            .into_diagnostic()??;
        let wrapped = Zeroizing::new(pwd.expose().trim().to_string());
        if wrapped.is_empty() {
            return Err(
                CliExitError::usage("empty_api_key", cli_tr("cli.llm.empty_api_key")).into(),
            );
        }
        (wrapped, "tty_prompt")
    };

    store_profile_api_key(keychain, &canonical_id, secret.as_str().trim())
        .map_err(|e| miette!("{e}"))?;

    let payload = ConfigLlmSetKeyOutput {
        action: "stored".to_string(),
        profile_id: canonical_id.clone(),
        key_source: key_source.to_string(),
    };
    if json {
        return write_json(out, &payload);
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.llm.key_stored",
            &[("id", &canonical_id), ("source", key_source)],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_llm_use(
    id: String,
    enable: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut cfg = load_effective_config(backend)?;
    let canonical_id = cfg.llm.profile(&id).map(|p| p.id.clone()).ok_or_else(|| {
        CliExitError::not_found(
            "llm_profile_not_found",
            cli_tr_fmt("cli.llm.profile_not_found", &[("id", &id)]),
        )
    })?;
    cfg.llm.active_profile_id = Some(canonical_id.clone());
    if enable {
        cfg.llm.enabled = true;
    }
    let enabled_after = cfg.llm.enabled;
    run_command(backend, CoreCommand::SaveConfig(Box::new(cfg))).await?;

    let payload = ConfigLlmProfileMutationOutput {
        action: "selected".to_string(),
        enabled: enabled_after,
        active_profile_id: Some(canonical_id.clone()),
        profile_id: canonical_id.clone(),
    };
    if json {
        return write_json(out, &payload);
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.llm.selected_line",
            &[
                ("id", &canonical_id),
                (
                    "enabled",
                    if enabled_after {
                        cli_tr("cli.common.enabled")
                    } else {
                        cli_tr("cli.common.disabled")
                    },
                ),
            ],
        )
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_llm_toggle(
    enabled: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut cfg = load_effective_config(backend)?;
    cfg.llm.enabled = enabled;
    let active_id = cfg.llm.active_profile_id.clone();
    run_command(backend, CoreCommand::SaveConfig(Box::new(cfg))).await?;

    let payload = ConfigLlmToggleOutput {
        enabled,
        active_profile_id: active_id,
    };
    if json {
        return write_json(out, &payload);
    }
    writeln!(
        out,
        "{}",
        if enabled {
            cli_tr("cli.llm.enabled_line")
        } else {
            cli_tr("cli.llm.disabled_line")
        }
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_llm_models(
    id: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile_id = id.unwrap_or_default();
    let events = run_command(backend, CoreCommand::ListLlmModels { profile_id }).await?;
    let (resolved_id, models) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LlmModelsListed { profile_id, models } => Some((profile_id, models)),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "LlmModelsListed")],
                )
            )
        })?;

    if json {
        return write_json(
            out,
            &ConfigLlmModelsOutput {
                profile_id: resolved_id,
                models,
            },
        );
    }

    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.llm.models_header",
            &[
                ("id", &resolved_id),
                ("count", &format_number(models.len())),
            ],
        )
    )
    .into_diagnostic()?;
    if models.is_empty() {
        writeln!(out, "{}", cli_tr("cli.llm.models_empty")).into_diagnostic()?;
        return Ok(());
    }
    for m in &models {
        let name_part = m
            .display_name
            .as_deref()
            .filter(|d| !d.is_empty() && *d != m.id)
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        writeln!(out, "  - {}{} [{}]", m.id, name_part, m.provider).into_diagnostic()?;
    }
    Ok(())
}

async fn run_llm_test(
    id: Option<String>,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile_id = id.unwrap_or_default();
    let events = run_command(backend, CoreCommand::TestLlmProfile { profile_id }).await?;
    let probe: LlmProbeResult = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LlmProfileTested(p) => Some(*p),
            _ => None,
        })
        .ok_or_else(|| {
            miette!(
                "{}",
                cli_tr_fmt(
                    "cli.common.missing_backend_event",
                    &[("event", "LlmProfileTested")],
                )
            )
        })?;

    if json {
        write_json(out, &probe)?;
    } else {
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.llm.test_header",
                &[
                    ("id", &probe.profile_id),
                    (
                        "status",
                        if probe.ok {
                            cli_tr("cli.llm.test_ok")
                        } else {
                            cli_tr("cli.llm.test_failed")
                        },
                    ),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.llm.test_details",
                &[
                    ("protocol", probe.protocol.as_str()),
                    ("model", &probe.model),
                    ("ms", &probe.latency_ms.to_string()),
                    (
                        "structured",
                        if probe.structured_supported {
                            cli_tr("cli.common.yes")
                        } else {
                            cli_tr("cli.common.no")
                        },
                    ),
                ],
            )
        )
        .into_diagnostic()?;
        writeln!(out, "  {}", probe.detail).into_diagnostic()?;
    }

    if !probe.ok {
        return Err(CliExitError::findings(
            "llm_probe_failed",
            cli_tr_fmt(
                "cli.llm.probe_failed_err",
                &[("id", &probe.profile_id), ("detail", &probe.detail)],
            ),
        )
        .into());
    }
    Ok(())
}

async fn run_llm_remove(
    id: String,
    keep_key: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    keychain: &dyn KeychainBackend,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let mut cfg = load_effective_config(backend)?;
    let idx = cfg
        .llm
        .profiles
        .iter()
        .position(|p| p.id.eq_ignore_ascii_case(id.trim()))
        .ok_or_else(|| {
            CliExitError::not_found(
                "llm_profile_not_found",
                cli_tr_fmt("cli.llm.profile_not_found", &[("id", &id)]),
            )
        })?;
    let removed = cfg.llm.profiles.remove(idx);
    if cfg
        .llm
        .active_profile_id
        .as_deref()
        .is_some_and(|aid| aid.eq_ignore_ascii_case(&removed.id))
    {
        cfg.llm.active_profile_id = None;
    }
    let active_after = cfg.llm.active_profile_id.clone();
    let enabled_after = cfg.llm.enabled;
    run_command(backend, CoreCommand::SaveConfig(Box::new(cfg))).await?;

    if !keep_key {
        delete_profile_api_key(keychain, &removed.id).map_err(|e| miette!("{e}"))?;
    }

    let payload = ConfigLlmProfileMutationOutput {
        action: "removed".to_string(),
        enabled: enabled_after,
        active_profile_id: active_after,
        profile_id: removed.id.clone(),
    };
    if json {
        return write_json(out, &payload);
    }
    writeln!(
        out,
        "{}",
        cli_tr_fmt("cli.llm.removed_line", &[("id", &removed.id)])
    )
    .into_diagnostic()?;
    Ok(())
}
