use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::load_plain_whitelist_file;
use broomie_core::platform::StandardPaths;
use broomie_core::safety::build_custom_disk_hook_argv;
use broomie_core::{BroomieConfig, CoreBackend, CoreCommand, CoreEvent};
use miette::{IntoDiagnostic, miette};
use serde::Serialize;
use serde_json::Value;

use crate::cli::{ConfigArgs, ConfigSubcommand, ConfigWhitelistArgs, ConfigWhitelistSubcommand};
use crate::commands::{ConfirmPolicy, run_command};
use crate::output::{CliExitError, write_json};

const REDACTED_MARKER: &str = "[REDACTED]";

#[derive(Debug, Clone, Serialize)]
struct ConfigGetOutput {
    key: String,
    value: Value,
    redacted: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigMutationOutput {
    dry_run: bool,
    updated_key: Option<String>,
    config_path: PathBuf,
    config: Value,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigValidationOutput {
    valid: bool,
    config_path: PathBuf,
    errors: Vec<String>,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigWhitelistOutput {
    whitelist_file: PathBuf,
    whitelist_paths: Vec<String>,
    config_excludes: Vec<String>,
    whitelist_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigWhitelistUpdateOutput {
    dry_run: bool,
    action: String,
    scope: String,
    entry: Option<String>,
    changed: bool,
    target_path: Option<PathBuf>,
    entries: Vec<String>,
}

/// Dispatches `broomie config <show|get|set|reset|validate|whitelist>`.
pub async fn run_config(
    args: ConfigArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    match args.command {
        ConfigSubcommand::Show => run_config_show(json, backend, out).await,
        ConfigSubcommand::Get { key } => run_config_get(&key, json, backend, out).await,
        ConfigSubcommand::Set {
            key,
            value,
            dry_run,
        } => run_config_set(&key, &value, dry_run, json, backend, out).await,
        ConfigSubcommand::Reset { dry_run, yes } => {
            run_config_reset(dry_run, yes, json, backend, confirm, out).await
        }
        ConfigSubcommand::Validate => run_config_validate(json, backend, out).await,
        ConfigSubcommand::Whitelist(wl_args) => {
            run_config_whitelist(wl_args, json, backend, confirm, out).await
        }
    }
}

fn load_effective_config(backend: &Arc<dyn CoreBackend>) -> miette::Result<BroomieConfig> {
    let paths = backend.paths();
    let cfg_path = paths.broomie_config_path();
    if cfg_path.exists() {
        BroomieConfig::load_or_default_read_only(&paths).map_err(miette::Report::new)
    } else {
        Ok(backend.config())
    }
}

fn is_secret_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower == "virustotal_api_key"
        || lower == "explainer_byok_api_key"
        || lower.ends_with(".app_token")
        || lower.ends_with(".bot_token")
        || lower.ends_with(".webhook_url")
        || lower.ends_with(".token")
        || lower.ends_with(".password")
        || lower.ends_with(".headers")
        || lower.contains(".headers.")
        || lower.contains("api_key")
}

fn redact_sensitive_json_fields(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                let is_sensitive = matches!(
                    lower.as_str(),
                    "virustotal_api_key"
                        | "explainer_byok_api_key"
                        | "app_token"
                        | "bot_token"
                        | "webhook_url"
                        | "token"
                        | "password"
                        | "secret"
                        | "headers"
                ) || lower.contains("api_key");

                if is_sensitive {
                    match v {
                        Value::Null => {}
                        Value::Object(hdrs) if lower == "headers" => {
                            for hv in hdrs.values_mut() {
                                *hv = Value::String(REDACTED_MARKER.to_string());
                            }
                        }
                        Value::Array(pairs) if lower == "headers" => {
                            for entry in pairs {
                                if let Value::Array(pair) = entry
                                    && pair.len() >= 2
                                {
                                    pair[1] = Value::String(REDACTED_MARKER.to_string());
                                } else {
                                    *entry = Value::String(REDACTED_MARKER.to_string());
                                }
                            }
                        }
                        Value::String(s) if s.trim().is_empty() => {}
                        _ => *v = Value::String(REDACTED_MARKER.to_string()),
                    }
                } else {
                    redact_sensitive_json_fields(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_sensitive_json_fields(item);
            }
        }
        _ => {}
    }
}

fn redacted_config_value(cfg: &BroomieConfig) -> miette::Result<Value> {
    let mut val = serde_json::to_value(cfg).into_diagnostic()?;
    redact_sensitive_json_fields(&mut val);
    if let Some(obj) = val.as_object_mut() {
        let vt_set = cfg
            .virustotal_api_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let byok_set = cfg
            .explainer_byok_api_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        obj.insert(
            "virustotal_api_key".to_string(),
            if vt_set {
                Value::String(REDACTED_MARKER.to_string())
            } else {
                Value::Null
            },
        );
        obj.insert(
            "explainer_byok_api_key".to_string(),
            if byok_set {
                Value::String(REDACTED_MARKER.to_string())
            } else {
                Value::Null
            },
        );
    }
    Ok(val)
}

fn lookup_dot_path<'a>(root: &'a Value, dot_path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for part in dot_path.split('.') {
        if part.is_empty() {
            return None;
        }
        match cur {
            Value::Object(map) => cur = map.get(part)?,
            Value::Array(arr) => {
                let idx = part.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn parse_cli_config_value(raw: &str, existing_hint: Option<&Value>) -> Value {
    let trimmed = raw.trim();
    match existing_hint {
        Some(Value::String(_)) => Value::String(raw.to_string()),
        Some(Value::Bool(_)) => match trimmed.to_ascii_lowercase().as_str() {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => serde_json::from_str::<Value>(trimmed)
                .unwrap_or_else(|_| Value::String(raw.to_string())),
        },
        _ => {
            if matches!(trimmed, "null" | "true" | "false")
                || trimmed.starts_with('[')
                || trimmed.starts_with('{')
                || trimmed.starts_with('"')
                || trimmed.parse::<i64>().is_ok()
                || trimmed.parse::<f64>().is_ok()
            {
                serde_json::from_str::<Value>(trimmed)
                    .unwrap_or_else(|_| Value::String(raw.to_string()))
            } else {
                Value::String(raw.to_string())
            }
        }
    }
}

fn set_dot_path(root: &mut Value, dot_path: &str, new_value_raw: &str) -> miette::Result<()> {
    let parts: Vec<&str> = dot_path.split('.').collect();
    if parts.is_empty() || parts.iter().any(|p| p.trim().is_empty()) {
        return Err(CliExitError::usage(
            "invalid_config_key",
            format!("invalid config key '{dot_path}'"),
        )
        .into());
    }

    let mut cur = root;
    for part in &parts[..parts.len() - 1] {
        cur = match cur {
            Value::Object(map) => map.get_mut(*part).ok_or_else(|| {
                miette::Report::new(CliExitError::not_found(
                    "config_key_not_found",
                    format!("configuration key '{dot_path}' not found"),
                ))
            })?,
            _ => {
                return Err(CliExitError::not_found(
                    "config_key_not_found",
                    format!("configuration key '{dot_path}' not found"),
                )
                .into());
            }
        };
    }

    let leaf = parts[parts.len() - 1];
    let Value::Object(map) = cur else {
        return Err(CliExitError::not_found(
            "config_key_not_found",
            format!("configuration key '{dot_path}' not found"),
        )
        .into());
    };
    let slot = map.get_mut(leaf).ok_or_else(|| {
        miette::Report::new(CliExitError::not_found(
            "config_key_not_found",
            format!("configuration key '{dot_path}' not found"),
        ))
    })?;
    *slot = parse_cli_config_value(new_value_raw, Some(slot));
    Ok(())
}

fn validate_config_semantics(
    cfg: &BroomieConfig,
    paths: &StandardPaths,
) -> (Vec<String>, Vec<String>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if !cfg.runaway_cpu_percent.is_finite() || cfg.runaway_cpu_percent <= 0.0 {
        errors.push("runaway_cpu_percent must be a positive finite number".to_string());
    }
    if cfg.runaway_rss_mb == 0 {
        errors.push("runaway_rss_mb must be >= 1".to_string());
    }
    if cfg.radar_interval_minutes == 0 {
        errors.push("radar_interval_minutes must be >= 1".to_string());
    }
    if let Some(ref ep) = cfg.explainer_ollama_endpoint {
        let lower = ep.trim().to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            errors
                .push("explainer_ollama_endpoint must start with http:// or https://".to_string());
        }
    }
    for hook in &cfg.custom_disk_hooks {
        if hook.id.trim().is_empty() {
            errors.push("custom_disk_hooks entry has an empty id".to_string());
            continue;
        }
        if let Err(err) = build_custom_disk_hook_argv(&hook.command_template, &paths.home) {
            errors.push(format!("custom disk hook '{}' invalid: {err}", hook.id));
        }
    }
    if let Some(c) = cfg.ddrescue_thermal_pause_celsius
        && !(20..=110).contains(&c)
    {
        warnings.push(format!(
            "ddrescue_thermal_pause_celsius={c} is outside typical 20..=110°C operating range"
        ));
    }

    let wl_path = paths.config_dir.join("whitelist");
    if let Ok(meta) = std::fs::symlink_metadata(&wl_path) {
        if meta.file_type().is_symlink() {
            errors.push(format!(
                "whitelist file '{}' must not be a symlink (skipped by SafetyGuard)",
                wl_path.display()
            ));
        } else if meta.len() > 1024 * 1024 {
            errors.push(format!(
                "whitelist file '{}' exceeds 1 MiB safety limit",
                wl_path.display()
            ));
        }
    }

    (errors, warnings)
}

async fn run_config_show(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let cfg = load_effective_config(backend)?;
    let val = redacted_config_value(&cfg)?;
    if json {
        return write_json(out, &val);
    }

    let cfg_path = backend.paths().broomie_config_path();
    writeln!(out, "Broomie Configuration ({})", cfg_path.display()).into_diagnostic()?;
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            let rendered = match v {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other).unwrap_or_else(|_| "<invalid>".to_string()),
            };
            writeln!(out, "  {k:<32} = {rendered}").into_diagnostic()?;
        }
    }
    Ok(())
}

async fn run_config_get(
    key: &str,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let cfg = load_effective_config(backend)?;
    let val = redacted_config_value(&cfg)?;
    let found = lookup_dot_path(&val, key).cloned().ok_or_else(|| {
        miette::Report::new(CliExitError::not_found(
            "config_key_not_found",
            format!("configuration key '{key}' not found"),
        ))
    })?;

    let mut clean_val = found;
    let redacted = if is_secret_key(key) {
        if !clean_val.is_null() {
            clean_val = Value::String(REDACTED_MARKER.to_string());
        }
        true
    } else {
        redact_sensitive_json_fields(&mut clean_val);
        false
    };

    if json {
        return write_json(
            out,
            &ConfigGetOutput {
                key: key.to_string(),
                value: clean_val,
                redacted,
            },
        );
    }

    match &clean_val {
        Value::String(s) => writeln!(out, "{s}").into_diagnostic()?,
        other => writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(other).into_diagnostic()?
        )
        .into_diagnostic()?,
    }
    Ok(())
}

async fn run_config_set(
    key: &str,
    raw_value: &str,
    dry_run: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if is_secret_key(key) {
        return Err(CliExitError::usage(
            "secret_key_cli_forbidden",
            "API keys and webhook tokens must not be passed via `broomie config set` arguments; use OS keychain or interactive settings",
        )
        .into());
    }

    let current = load_effective_config(backend)?;
    let mut val = serde_json::to_value(&current).into_diagnostic()?;
    set_dot_path(&mut val, key, raw_value)?;

    let mut updated: BroomieConfig = serde_json::from_value(val).map_err(|err| {
        miette::Report::new(CliExitError::usage(
            "invalid_config_value",
            format!("invalid value for '{key}': {err}"),
        ))
    })?;
    // Preserve loaded secrets unchanged in memory.
    updated.virustotal_api_key = current.virustotal_api_key.clone();
    updated.explainer_byok_api_key = current.explainer_byok_api_key.clone();

    let paths = backend.paths();
    let (errors, _warnings) = validate_config_semantics(&updated, &paths);
    if !errors.is_empty() {
        return Err(CliExitError::usage(
            "invalid_config_value",
            format!(
                "invalid configuration after setting '{key}': {}",
                errors.join("; ")
            ),
        )
        .into());
    }

    let final_cfg = if dry_run {
        updated
    } else {
        let events = run_command(backend, CoreCommand::SaveConfig(updated.clone())).await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::ConfigUpdated(saved) => Some(saved),
                _ => None,
            })
            .unwrap_or(updated)
    };

    let payload = ConfigMutationOutput {
        dry_run,
        updated_key: Some(key.to_string()),
        config_path: paths.broomie_config_path(),
        config: redacted_config_value(&final_cfg)?,
    };
    if json {
        return write_json(out, &payload);
    }

    let mode_tag = if dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Configuration updated{mode_tag}: {key} -> {}",
        payload.config_path.display()
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_config_reset(
    dry_run: bool,
    yes: bool,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let cfg_path = backend.paths().broomie_config_path();
    if !dry_run && !yes {
        let prompt = format!(
            "Reset configuration `{}` to default settings?",
            cfg_path.display()
        );
        if !confirm.confirm_action(&prompt, "config reset")? {
            return Err(CliExitError::cancelled("config reset aborted by user").into());
        }
    }

    let defaults = BroomieConfig::default();
    let final_cfg = if dry_run {
        defaults
    } else {
        let events = run_command(backend, CoreCommand::SaveConfig(defaults.clone())).await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::ConfigUpdated(saved) => Some(saved),
                _ => None,
            })
            .unwrap_or(defaults)
    };

    let payload = ConfigMutationOutput {
        dry_run,
        updated_key: None,
        config_path: cfg_path,
        config: redacted_config_value(&final_cfg)?,
    };
    if json {
        return write_json(out, &payload);
    }

    let mode_tag = if dry_run { " [DRY-RUN]" } else { "" };
    writeln!(
        out,
        "Reset configuration{mode_tag} at {}.",
        payload.config_path.display()
    )
    .into_diagnostic()?;
    Ok(())
}

async fn run_config_validate(
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let paths = backend.paths();
    let cfg_path = paths.broomie_config_path();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if cfg_path.exists() {
        match BroomieConfig::load_from(&cfg_path) {
            Ok(cfg) => {
                let (sem_err, sem_warn) = validate_config_semantics(&cfg, &paths);
                errors.extend(sem_err);
                warnings.extend(sem_warn);
            }
            Err(err) => errors.push(err.to_string()),
        }
    } else {
        let cfg = backend.config();
        let (sem_err, sem_warn) = validate_config_semantics(&cfg, &paths);
        errors.extend(sem_err);
        warnings.extend(sem_warn);
        warnings.push(format!(
            "config file `{}` does not exist yet (defaults active)",
            cfg_path.display()
        ));
    }

    let valid = errors.is_empty();
    let payload = ConfigValidationOutput {
        valid,
        config_path: cfg_path,
        errors,
        warnings,
    };

    if json {
        write_json(out, &payload)?;
    } else {
        writeln!(
            out,
            "Config Validation ({}): {}",
            payload.config_path.display(),
            if payload.valid { "VALID" } else { "INVALID" }
        )
        .into_diagnostic()?;
        for w in &payload.warnings {
            writeln!(out, "  WARN:  {w}").into_diagnostic()?;
        }
        for e in &payload.errors {
            writeln!(out, "  ERROR: {e}").into_diagnostic()?;
        }
    }

    if !valid {
        return Err(CliExitError::findings(
            "config_invalid",
            format!(
                "configuration validation failed with {} error(s)",
                payload.errors.len()
            ),
        )
        .into());
    }
    Ok(())
}

fn read_raw_whitelist_lines(wl_path: &std::path::Path) -> miette::Result<Vec<String>> {
    match std::fs::symlink_metadata(wl_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(miette!(
                    "refusing to read/modify symlinked whitelist file '{}'",
                    wl_path.display()
                ));
            }
            if !meta.is_file() {
                return Err(miette!(
                    "whitelist path '{}' is not a regular file",
                    wl_path.display()
                ));
            }
            if meta.len() > 1024 * 1024 {
                return Err(miette!(
                    "whitelist file '{}' exceeds 1 MiB limit",
                    wl_path.display()
                ));
            }
            let raw = std::fs::read_to_string(wl_path).into_diagnostic()?;
            Ok(raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err).into_diagnostic(),
    }
}

fn write_whitelist_lines_atomic(
    wl_path: &std::path::Path,
    entries: &[String],
) -> miette::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(wl_path)
        && meta.file_type().is_symlink()
    {
        return Err(miette!(
            "refusing to overwrite symlinked whitelist file '{}'",
            wl_path.display()
        ));
    }
    let parent = wl_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| miette!("invalid whitelist path"))?;
    std::fs::create_dir_all(parent).into_diagnostic()?;

    let mut body =
        String::from("# Broomie SafetyGuard whitelist entries (one path or glob per line)\n");
    for entry in entries {
        body.push_str(entry);
        body.push('\n');
    }

    let tmp_path = parent.join(format!(".whitelist.tmp.{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp_path).into_diagnostic()?;
    f.write_all(body.as_bytes()).into_diagnostic()?;
    f.flush().into_diagnostic()?;
    f.sync_all().into_diagnostic()?;
    drop(f);
    std::fs::rename(&tmp_path, wl_path).into_diagnostic()?;
    Ok(())
}

async fn run_config_whitelist(
    args: ConfigWhitelistArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let paths = backend.paths();
    let wl_path = paths.config_dir.join("whitelist");

    match args.command {
        ConfigWhitelistSubcommand::List => {
            let cfg = load_effective_config(backend)?;
            let wl_entries = load_plain_whitelist_file(&paths);
            let output = ConfigWhitelistOutput {
                whitelist_file: wl_path,
                whitelist_paths: wl_entries,
                config_excludes: cfg.excludes,
                whitelist_domains: cfg.whitelist_domains,
            };
            if json {
                return write_json(out, &output);
            }
            writeln!(
                out,
                "Whitelist ({}): {} path(s), {} domain(s), {} config exclude(s)",
                output.whitelist_file.display(),
                output.whitelist_paths.len(),
                output.whitelist_domains.len(),
                output.config_excludes.len()
            )
            .into_diagnostic()?;
            for entry in &output.whitelist_paths {
                writeln!(out, "  [path]    {entry}").into_diagnostic()?;
            }
            for dom in &output.whitelist_domains {
                writeln!(out, "  [domain]  {dom}").into_diagnostic()?;
            }
            for ex in &output.config_excludes {
                writeln!(out, "  [exclude] {ex}").into_diagnostic()?;
            }
            Ok(())
        }
        ConfigWhitelistSubcommand::Add {
            entry,
            domain,
            dry_run,
        } => {
            let trimmed = entry.trim().to_string();
            if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
                return Err(CliExitError::usage(
                    "invalid_whitelist_entry",
                    "whitelist entry must be a single non-empty line",
                )
                .into());
            }
            if domain {
                let mut cfg = load_effective_config(backend)?;
                let mut changed = false;
                if !cfg.whitelist_domains.contains(&trimmed) {
                    cfg.whitelist_domains.push(trimmed.clone());
                    changed = true;
                    if !dry_run {
                        let _ = run_command(backend, CoreCommand::SaveConfig(cfg.clone())).await?;
                    }
                }
                let payload = ConfigWhitelistUpdateOutput {
                    dry_run,
                    action: "add".to_string(),
                    scope: "domain".to_string(),
                    entry: Some(trimmed),
                    changed,
                    target_path: Some(paths.broomie_config_path()),
                    entries: cfg.whitelist_domains,
                };
                if json {
                    return write_json(out, &payload);
                }
                writeln!(
                    out,
                    "Domain whitelist{}: {} ({})",
                    if dry_run { " [DRY-RUN]" } else { "" },
                    payload.entry.as_deref().unwrap_or(""),
                    if changed { "added" } else { "already present" }
                )
                .into_diagnostic()?;
                return Ok(());
            }

            let mut lines = read_raw_whitelist_lines(&wl_path)?;
            let mut changed = false;
            if !lines.contains(&trimmed) {
                lines.push(trimmed.clone());
                changed = true;
                if !dry_run {
                    write_whitelist_lines_atomic(&wl_path, &lines)?;
                }
            }
            let payload = ConfigWhitelistUpdateOutput {
                dry_run,
                action: "add".to_string(),
                scope: "path".to_string(),
                entry: Some(trimmed),
                changed,
                target_path: Some(wl_path),
                entries: lines,
            };
            if json {
                return write_json(out, &payload);
            }
            writeln!(
                out,
                "Path whitelist{}: {} ({})",
                if dry_run { " [DRY-RUN]" } else { "" },
                payload.entry.as_deref().unwrap_or(""),
                if changed { "added" } else { "already present" }
            )
            .into_diagnostic()?;
            Ok(())
        }
        ConfigWhitelistSubcommand::Remove {
            entry,
            domain,
            dry_run,
        } => {
            let trimmed = entry.trim().to_string();
            if domain {
                let mut cfg = load_effective_config(backend)?;
                let before = cfg.whitelist_domains.len();
                cfg.whitelist_domains.retain(|d| d != &trimmed);
                if cfg.whitelist_domains.len() == before {
                    return Err(CliExitError::not_found(
                        "whitelist_entry_not_found",
                        format!("domain whitelist entry '{trimmed}' not found"),
                    )
                    .into());
                }
                if !dry_run {
                    let _ = run_command(backend, CoreCommand::SaveConfig(cfg.clone())).await?;
                }
                let payload = ConfigWhitelistUpdateOutput {
                    dry_run,
                    action: "remove".to_string(),
                    scope: "domain".to_string(),
                    entry: Some(trimmed),
                    changed: true,
                    target_path: Some(paths.broomie_config_path()),
                    entries: cfg.whitelist_domains,
                };
                if json {
                    return write_json(out, &payload);
                }
                writeln!(
                    out,
                    "Removed domain whitelist entry{} '{}'.",
                    if dry_run { " [DRY-RUN]" } else { "" },
                    payload.entry.as_deref().unwrap_or("")
                )
                .into_diagnostic()?;
                return Ok(());
            }

            let mut lines = read_raw_whitelist_lines(&wl_path)?;
            let before = lines.len();
            lines.retain(|l| l != &trimmed);
            if lines.len() == before {
                return Err(CliExitError::not_found(
                    "whitelist_entry_not_found",
                    format!("path whitelist entry '{trimmed}' not found"),
                )
                .into());
            }
            if !dry_run {
                write_whitelist_lines_atomic(&wl_path, &lines)?;
            }
            let payload = ConfigWhitelistUpdateOutput {
                dry_run,
                action: "remove".to_string(),
                scope: "path".to_string(),
                entry: Some(trimmed),
                changed: true,
                target_path: Some(wl_path),
                entries: lines,
            };
            if json {
                return write_json(out, &payload);
            }
            writeln!(
                out,
                "Removed path whitelist entry{} '{}'.",
                if dry_run { " [DRY-RUN]" } else { "" },
                payload.entry.as_deref().unwrap_or("")
            )
            .into_diagnostic()?;
            Ok(())
        }
        ConfigWhitelistSubcommand::Clear {
            domain,
            dry_run,
            yes,
        } => {
            if !dry_run && !yes {
                let target_desc = if domain {
                    "all whitelist domains"
                } else {
                    "all whitelist paths"
                };
                let prompt = format!("Clear {target_desc}?");
                if !confirm.confirm_action(&prompt, "whitelist clear")? {
                    return Err(CliExitError::cancelled("whitelist clear aborted by user").into());
                }
            }

            if domain {
                let mut cfg = load_effective_config(backend)?;
                let changed = !cfg.whitelist_domains.is_empty();
                cfg.whitelist_domains.clear();
                if changed && !dry_run {
                    let _ = run_command(backend, CoreCommand::SaveConfig(cfg)).await?;
                }
                let payload = ConfigWhitelistUpdateOutput {
                    dry_run,
                    action: "clear".to_string(),
                    scope: "domain".to_string(),
                    entry: None,
                    changed,
                    target_path: Some(paths.broomie_config_path()),
                    entries: Vec::new(),
                };
                if json {
                    return write_json(out, &payload);
                }
                writeln!(
                    out,
                    "Cleared domain whitelist{}.",
                    if dry_run { " [DRY-RUN]" } else { "" }
                )
                .into_diagnostic()?;
                return Ok(());
            }

            let lines = read_raw_whitelist_lines(&wl_path)?;
            let changed = !lines.is_empty();
            if changed && !dry_run {
                write_whitelist_lines_atomic(&wl_path, &[])?;
            }
            let payload = ConfigWhitelistUpdateOutput {
                dry_run,
                action: "clear".to_string(),
                scope: "path".to_string(),
                entry: None,
                changed,
                target_path: Some(wl_path),
                entries: Vec::new(),
            };
            if json {
                return write_json(out, &payload);
            }
            writeln!(
                out,
                "Cleared path whitelist{}.",
                if dry_run { " [DRY-RUN]" } else { "" }
            )
            .into_diagnostic()?;
            Ok(())
        }
    }
}
