//! 1-click MCP client setup (`broomie mcp install`) with CoW/timestamped backups.
//!
//! Detects installed AI coding-agent client configurations across Linux, macOS, and Windows,
//! creates a Copy-on-Write (or copy fallback) timestamped backup before modifying any existing
//! config file, enforces [`SafetyGuard`] and symlink checks, and uses structured `serde_json` /
//! `toml` mutation exclusively (never raw string interpolation).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use broomie_platform::{OsKind, PrivilegeLevel, StandardPaths, try_cow_clone_file};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::BroomieError;
use crate::safety::SafetyGuard;

const MAX_MCP_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const BROOMIE_SERVER_KEY: &str = "broomie";
const VALID_PROFILES: [&str; 5] = ["core", "dev", "security", "recovery", "full"];

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1);
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Supported AI coding-agent MCP clients for 1-click `broomie mcp install`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpClientKind {
    Claude,
    Cursor,
    Codex,
    Windsurf,
    Zed,
    Antigravity,
}

impl McpClientKind {
    /// All 6 supported AI coding-agent MCP client kinds.
    pub const ALL: [Self; 6] = [
        Self::Claude,
        Self::Cursor,
        Self::Codex,
        Self::Windsurf,
        Self::Zed,
        Self::Antigravity,
    ];

    /// Parses a client identifier case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" => Some(Self::Claude),
            "cursor" => Some(Self::Cursor),
            "codex" => Some(Self::Codex),
            "windsurf" => Some(Self::Windsurf),
            "zed" => Some(Self::Zed),
            "antigravity" => Some(Self::Antigravity),
            _ => None,
        }
    }

    /// Lowercase CLI identifier for this client.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Windsurf => "windsurf",
            Self::Zed => "zed",
            Self::Antigravity => "antigravity",
        }
    }

    /// Human-readable client label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Cursor => "Cursor",
            Self::Codex => "OpenAI Codex",
            Self::Windsurf => "Windsurf",
            Self::Zed => "Zed",
            Self::Antigravity => "Antigravity",
        }
    }
}

/// Target filter for `broomie mcp install`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpClientSelection {
    /// Configure all detected installed AI coding-agent clients.
    #[default]
    All,
    /// Configure a single named client.
    Client(McpClientKind),
}

/// Serialization format of a client's MCP configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpConfigFormat {
    Json,
    Toml,
}

/// Detected configuration status for a single MCP client target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpClientTargetStatus {
    pub client: McpClientKind,
    pub target_id: String,
    pub display_name: String,
    pub config_path: PathBuf,
    pub format: McpConfigFormat,
    pub client_detected: bool,
    pub config_exists: bool,
    pub broomie_configured: bool,
    pub configured_profile: Option<String>,
}

/// Operation performed on a client target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpInstallAction {
    Install,
    Uninstall,
}

/// Outcome for a single client target in [`McpInstallReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpInstallOutcome {
    WouldInstall,
    Installed,
    Updated,
    AlreadyUpToDate,
    WouldUninstall,
    Uninstalled,
    NotConfigured,
    SkippedNotDetected,
}

/// Per-target result returned by [`install_mcp_client_configs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpInstallTargetReport {
    pub client: McpClientKind,
    pub target_id: String,
    pub display_name: String,
    pub config_path: PathBuf,
    pub action: McpInstallAction,
    pub outcome: McpInstallOutcome,
    pub profile: String,
    pub backup_path: Option<PathBuf>,
    pub used_cow_backup: bool,
    pub preview_snippet: Option<String>,
}

/// Parameters for [`install_mcp_client_configs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpInstallRequest {
    pub selection: McpClientSelection,
    pub profile: String,
    pub dry_run: bool,
    pub uninstall: bool,
    #[serde(default)]
    pub command_override: Option<String>,
}

impl Default for McpInstallRequest {
    fn default() -> Self {
        Self {
            selection: McpClientSelection::All,
            profile: "full".to_string(),
            dry_run: false,
            uninstall: false,
            command_override: None,
        }
    }
}

/// Aggregated report returned by `broomie mcp install` and `CoreCommand::InstallMcpClientConfigs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpInstallReport {
    pub dry_run: bool,
    pub uninstall: bool,
    pub profile: String,
    pub command: String,
    pub args: Vec<String>,
    pub backup_dir: PathBuf,
    pub targets: Vec<McpInstallTargetReport>,
}

/// Validates and normalizes an MCP profile identifier (`core|dev|security|recovery|full`).
pub fn normalize_mcp_profile_name(raw: &str) -> Result<String, BroomieError> {
    let lower = raw.trim().to_ascii_lowercase();
    if VALID_PROFILES.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(BroomieError::Other(format!(
            "invalid MCP profile '{raw}': expected one of core, dev, security, recovery, full"
        )))
    }
}

/// Resolves the `broomie` CLI executable path to embed in client MCP configs.
#[must_use]
pub fn resolve_mcp_command_path(current_exe: Option<&Path>) -> String {
    let Some(exe) = current_exe else {
        return "broomie".to_string();
    };
    let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
    if stem.eq_ignore_ascii_case("broomie") {
        return exe.to_string_lossy().into_owned();
    }
    if stem.eq_ignore_ascii_case("broomie-gui")
        && let Some(parent) = exe.parent()
    {
        let sibling_name = if exe
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            "broomie.exe"
        } else {
            "broomie"
        };
        let sibling = parent.join(sibling_name);
        if sibling.is_file() {
            return sibling.to_string_lossy().into_owned();
        }
    }
    "broomie".to_string()
}

struct ClientDescriptor {
    client: McpClientKind,
    target_id: &'static str,
    display_name: &'static str,
    config_path: PathBuf,
    format: McpConfigFormat,
    client_detected: bool,
    json_container_key: &'static str,
}

fn xdg_config_dir(paths: &StandardPaths) -> PathBuf {
    if paths.config_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.config_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.home.join(".config")
}

fn app_support_dir(paths: &StandardPaths, os: &OsKind) -> PathBuf {
    match os {
        OsKind::MacOs { .. } => paths.home.join("Library").join("Application Support"),
        OsKind::Windows { .. } => paths.home.join("AppData").join("Roaming"),
        OsKind::Linux(_) => xdg_config_dir(paths),
    }
}

fn zed_config_path(paths: &StandardPaths, os: &OsKind) -> PathBuf {
    match os {
        OsKind::Windows { .. } => app_support_dir(paths, os).join("Zed").join("settings.json"),
        OsKind::Linux(_) | OsKind::MacOs { .. } => {
            xdg_config_dir(paths).join("zed").join("settings.json")
        }
    }
}

fn claude_desktop_config_path(paths: &StandardPaths, os: &OsKind) -> PathBuf {
    app_support_dir(paths, os)
        .join("Claude")
        .join("claude_desktop_config.json")
}

fn antigravity_config_path(paths: &StandardPaths) -> (PathBuf, bool) {
    let agy_dir = paths.home.join(".gemini").join("antigravity");
    let agy_cfg = agy_dir.join("mcp_config.json");
    let legacy_cfg = paths
        .home
        .join(".gemini")
        .join("config")
        .join("mcp_config.json");
    let agy_cli_dir = paths.home.join(".gemini").join("antigravity-cli");

    if agy_cfg.is_file() {
        return (agy_cfg, true);
    }
    if legacy_cfg.is_file() {
        return (legacy_cfg, true);
    }
    let detected = agy_dir.is_dir() || agy_cli_dir.is_dir();
    (agy_cfg, detected)
}

fn build_descriptors(paths: &StandardPaths, os: &OsKind) -> Vec<ClientDescriptor> {
    let home = &paths.home;

    let claude_code_cfg = home.join(".claude.json");
    let claude_code_detected = claude_code_cfg.is_file() || home.join(".claude").is_dir();

    let claude_desktop_cfg = claude_desktop_config_path(paths, os);
    let claude_desktop_detected =
        claude_desktop_cfg.is_file() || claude_desktop_cfg.parent().is_some_and(Path::is_dir);

    let cursor_cfg = home.join(".cursor").join("mcp.json");
    let cursor_detected = cursor_cfg.is_file() || home.join(".cursor").is_dir();

    let codex_cfg = home.join(".codex").join("config.toml");
    let codex_detected = codex_cfg.is_file() || home.join(".codex").is_dir();

    let windsurf_cfg = home
        .join(".codeium")
        .join("windsurf")
        .join("mcp_config.json");
    let windsurf_detected = windsurf_cfg.is_file()
        || home.join(".codeium").join("windsurf").is_dir()
        || home.join(".windsurf").is_dir();

    let zed_cfg = zed_config_path(paths, os);
    let zed_detected = zed_cfg.is_file() || zed_cfg.parent().is_some_and(Path::is_dir);

    let (agy_cfg, agy_detected) = antigravity_config_path(paths);

    vec![
        ClientDescriptor {
            client: McpClientKind::Claude,
            target_id: "claude-code",
            display_name: "Claude Code",
            config_path: claude_code_cfg,
            format: McpConfigFormat::Json,
            client_detected: claude_code_detected,
            json_container_key: "mcpServers",
        },
        ClientDescriptor {
            client: McpClientKind::Claude,
            target_id: "claude-desktop",
            display_name: "Claude Desktop",
            config_path: claude_desktop_cfg,
            format: McpConfigFormat::Json,
            client_detected: claude_desktop_detected,
            json_container_key: "mcpServers",
        },
        ClientDescriptor {
            client: McpClientKind::Cursor,
            target_id: "cursor",
            display_name: "Cursor",
            config_path: cursor_cfg,
            format: McpConfigFormat::Json,
            client_detected: cursor_detected,
            json_container_key: "mcpServers",
        },
        ClientDescriptor {
            client: McpClientKind::Codex,
            target_id: "codex",
            display_name: "OpenAI Codex",
            config_path: codex_cfg,
            format: McpConfigFormat::Toml,
            client_detected: codex_detected,
            json_container_key: "mcp_servers",
        },
        ClientDescriptor {
            client: McpClientKind::Windsurf,
            target_id: "windsurf",
            display_name: "Windsurf",
            config_path: windsurf_cfg,
            format: McpConfigFormat::Json,
            client_detected: windsurf_detected,
            json_container_key: "mcpServers",
        },
        ClientDescriptor {
            client: McpClientKind::Zed,
            target_id: "zed",
            display_name: "Zed",
            config_path: zed_cfg,
            format: McpConfigFormat::Json,
            client_detected: zed_detected,
            json_container_key: "context_servers",
        },
        ClientDescriptor {
            client: McpClientKind::Antigravity,
            target_id: "antigravity",
            display_name: "Antigravity",
            config_path: agy_cfg,
            format: McpConfigFormat::Json,
            client_detected: agy_detected,
            json_container_key: "mcpServers",
        },
    ]
}

/// Detects all supported AI coding-agent MCP config targets and whether `broomie` is configured.
#[must_use]
pub fn detect_mcp_client_targets(paths: &StandardPaths, os: &OsKind) -> Vec<McpClientTargetStatus> {
    build_descriptors(paths, os)
        .into_iter()
        .map(|desc| {
            let config_exists = is_regular_non_symlink(&desc.config_path);
            let (broomie_configured, configured_profile) = if config_exists {
                inspect_configured_broomie(&desc.config_path, desc.format, desc.json_container_key)
            } else {
                (false, None)
            };
            McpClientTargetStatus {
                client: desc.client,
                target_id: desc.target_id.to_string(),
                display_name: desc.display_name.to_string(),
                config_path: desc.config_path,
                format: desc.format,
                client_detected: desc.client_detected,
                config_exists,
                broomie_configured,
                configured_profile,
            }
        })
        .collect()
}

/// Installs or uninstalls Broomie's read-only MCP entry across selected AI coding-agent configs.
///
/// Enforces [`SafetyGuard`] path checks, symlink refusal, CoW/timestamped backups before any
/// existing file modification, structured `serde_json` / `toml` editing, and atomic writes.
pub fn install_mcp_client_configs(
    paths: &StandardPaths,
    os: &OsKind,
    req: &McpInstallRequest,
) -> Result<McpInstallReport, BroomieError> {
    let profile = normalize_mcp_profile_name(&req.profile)?;
    let command = req
        .command_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || resolve_mcp_command_path(std::env::current_exe().ok().as_deref()),
            str::to_string,
        );
    let args = vec!["mcp".to_string(), "--profile".to_string(), profile.clone()];
    let backup_dir = paths.data_dir.join("backups").join("mcp");

    let guard = SafetyGuard::new(paths, PrivilegeLevel::User);
    guard.validate_recovery_target(&backup_dir)?;

    let descriptors = build_descriptors(paths, os);
    let selected: Vec<ClientDescriptor> = match req.selection {
        McpClientSelection::All => descriptors,
        McpClientSelection::Client(client) => descriptors
            .into_iter()
            .filter(|d| d.client == client)
            .collect(),
    };

    let mut targets = Vec::with_capacity(selected.len());
    for desc in selected {
        let report = process_single_target(
            &guard,
            &paths.home,
            &desc,
            req,
            &profile,
            &command,
            &args,
            &backup_dir,
        )?;
        targets.push(report);
    }

    Ok(McpInstallReport {
        dry_run: req.dry_run,
        uninstall: req.uninstall,
        profile,
        command,
        args,
        backup_dir,
        targets,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_single_target(
    guard: &SafetyGuard,
    home: &Path,
    desc: &ClientDescriptor,
    req: &McpInstallRequest,
    profile: &str,
    command: &str,
    args: &[String],
    backup_dir: &Path,
) -> Result<McpInstallTargetReport, BroomieError> {
    let action = if req.uninstall {
        McpInstallAction::Uninstall
    } else {
        McpInstallAction::Install
    };

    let explicit_client = matches!(req.selection, McpClientSelection::Client(_));
    let should_skip_undetected = match req.selection {
        McpClientSelection::All => !desc.client_detected,
        // For `--client claude`, don't fabricate Claude Desktop config on Linux if only Claude Code exists (or vice-versa);
        // if neither Claude target is detected, install into `claude-code` (`~/.claude.json`).
        McpClientSelection::Client(McpClientKind::Claude) => {
            desc.target_id == "claude-desktop" && !desc.client_detected
        }
        McpClientSelection::Client(_) => false,
    };

    if should_skip_undetected {
        return Ok(McpInstallTargetReport {
            client: desc.client,
            target_id: desc.target_id.to_string(),
            display_name: desc.display_name.to_string(),
            config_path: desc.config_path.clone(),
            action,
            outcome: McpInstallOutcome::SkippedNotDetected,
            profile: profile.to_string(),
            backup_path: None,
            used_cow_backup: false,
            preview_snippet: None,
        });
    }

    validate_config_target(guard, home, &desc.config_path)?;

    let exists = fs::symlink_metadata(&desc.config_path).is_ok();
    if req.uninstall && !exists {
        return Ok(McpInstallTargetReport {
            client: desc.client,
            target_id: desc.target_id.to_string(),
            display_name: desc.display_name.to_string(),
            config_path: desc.config_path.clone(),
            action,
            outcome: McpInstallOutcome::NotConfigured,
            profile: profile.to_string(),
            backup_path: None,
            used_cow_backup: false,
            preview_snippet: None,
        });
    }

    let (raw_existing, orig_perms) = if exists {
        let meta = fs::symlink_metadata(&desc.config_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(BroomieError::Other(format!(
                "refusing to modify symlink or non-regular MCP config {}",
                desc.config_path.display()
            )));
        }
        if meta.len() > MAX_MCP_CONFIG_BYTES {
            return Err(BroomieError::Other(format!(
                "MCP config {} exceeds 4 MiB safety limit",
                desc.config_path.display()
            )));
        }
        let raw = fs::read_to_string(&desc.config_path)?;
        (Some(raw), Some(meta.permissions()))
    } else {
        (None, None)
    };

    let mutation = match desc.format {
        McpConfigFormat::Json => mutate_json_config(
            raw_existing.as_deref(),
            &desc.config_path,
            desc.client,
            desc.json_container_key,
            command,
            args,
            req.uninstall,
        )?,
        McpConfigFormat::Toml => mutate_toml_config(
            raw_existing.as_deref(),
            &desc.config_path,
            command,
            args,
            req.uninstall,
        )?,
    };

    let Some(plan) = mutation else {
        let outcome = if req.uninstall {
            McpInstallOutcome::NotConfigured
        } else {
            McpInstallOutcome::AlreadyUpToDate
        };
        return Ok(McpInstallTargetReport {
            client: desc.client,
            target_id: desc.target_id.to_string(),
            display_name: desc.display_name.to_string(),
            config_path: desc.config_path.clone(),
            action,
            outcome,
            profile: profile.to_string(),
            backup_path: None,
            used_cow_backup: false,
            preview_snippet: None,
        });
    };

    if req.dry_run {
        let outcome = if req.uninstall {
            McpInstallOutcome::WouldUninstall
        } else {
            McpInstallOutcome::WouldInstall
        };
        let _ = explicit_client;
        return Ok(McpInstallTargetReport {
            client: desc.client,
            target_id: desc.target_id.to_string(),
            display_name: desc.display_name.to_string(),
            config_path: desc.config_path.clone(),
            action,
            outcome,
            profile: profile.to_string(),
            backup_path: None,
            used_cow_backup: false,
            preview_snippet: Some(plan.preview_snippet),
        });
    }

    let (backup_path, used_cow_backup) = if exists {
        let (bp, cow) =
            create_cow_timestamped_backup(&desc.config_path, backup_dir, desc.target_id)?;
        (Some(bp), cow)
    } else {
        (None, false)
    };

    if let Some(parent) = desc.config_path.parent() {
        fs::create_dir_all(parent)?;
    }

    write_atomic_config(&desc.config_path, &plan.serialized, orig_perms.as_ref())?;

    // Post-write syntax verification; restore backup if verification fails.
    let written = fs::read_to_string(&desc.config_path)?;
    let valid_syntax = match desc.format {
        McpConfigFormat::Json => serde_json::from_str::<Value>(&written).is_ok(),
        McpConfigFormat::Toml => toml::from_str::<toml::Value>(&written).is_ok(),
    };
    if !valid_syntax {
        if let Some(orig) = raw_existing.as_deref() {
            drop(write_atomic_config(
                &desc.config_path,
                orig,
                orig_perms.as_ref(),
            ));
        }
        return Err(BroomieError::Other(format!(
            "rewritten MCP config {} failed post-write syntax verification",
            desc.config_path.display()
        )));
    }

    let outcome = if req.uninstall {
        McpInstallOutcome::Uninstalled
    } else if plan.already_had_broomie {
        McpInstallOutcome::Updated
    } else {
        McpInstallOutcome::Installed
    };

    Ok(McpInstallTargetReport {
        client: desc.client,
        target_id: desc.target_id.to_string(),
        display_name: desc.display_name.to_string(),
        config_path: desc.config_path.clone(),
        action,
        outcome,
        profile: profile.to_string(),
        backup_path,
        used_cow_backup,
        preview_snippet: None,
    })
}

struct ConfigMutation {
    serialized: String,
    preview_snippet: String,
    already_had_broomie: bool,
}

fn build_json_server_entry(client: McpClientKind, command: &str, args: &[String]) -> Value {
    let args_val = Value::Array(args.iter().cloned().map(Value::String).collect());
    let mut obj = Map::new();
    if client == McpClientKind::Zed {
        obj.insert("source".to_string(), Value::String("custom".to_string()));
    }
    obj.insert("command".to_string(), Value::String(command.to_string()));
    obj.insert("args".to_string(), args_val);
    Value::Object(obj)
}

fn mutate_json_config(
    raw_existing: Option<&str>,
    config_path: &Path,
    client: McpClientKind,
    container_key: &str,
    command: &str,
    args: &[String],
    uninstall: bool,
) -> Result<Option<ConfigMutation>, BroomieError> {
    let mut root: Value = match raw_existing {
        Some(raw) if !raw.trim().is_empty() => parse_json_lenient(raw).ok_or_else(|| {
            BroomieError::Other(format!(
                "MCP JSON config {} is invalid JSON/JSONC",
                config_path.display()
            ))
        })?,
        _ => Value::Object(Map::new()),
    };

    let root_obj = root.as_object_mut().ok_or_else(|| {
        BroomieError::Other(format!(
            "MCP JSON config {} root must be a JSON object",
            config_path.display()
        ))
    })?;

    if uninstall {
        let Some(container) = root_obj
            .get_mut(container_key)
            .and_then(Value::as_object_mut)
        else {
            return Ok(None);
        };
        if container.remove(BROOMIE_SERVER_KEY).is_none() {
            return Ok(None);
        }
        let serialized_json = serde_json::to_string_pretty(&root)
            .map_err(|e| BroomieError::Other(format!("failed serializing MCP JSON config: {e}")))?;
        let serialized = format!("{serialized_json}\n");
        let preview_snippet = format!(
            "remove `{container_key}.{BROOMIE_SERVER_KEY}` from {}",
            config_path.display()
        );
        return Ok(Some(ConfigMutation {
            serialized,
            preview_snippet,
            already_had_broomie: true,
        }));
    }

    let desired_entry = build_json_server_entry(client, command, args);
    let existing_matches = root_obj
        .get(container_key)
        .and_then(Value::as_object)
        .and_then(|c| c.get(BROOMIE_SERVER_KEY))
        == Some(&desired_entry);
    if existing_matches {
        return Ok(None);
    }

    let container = root_obj
        .entry(container_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let container_obj = container.as_object_mut().ok_or_else(|| {
        BroomieError::Other(format!(
            "MCP JSON config {} key `{container_key}` must be an object",
            config_path.display()
        ))
    })?;
    let already_had_broomie = container_obj.contains_key(BROOMIE_SERVER_KEY);
    container_obj.insert(BROOMIE_SERVER_KEY.to_string(), desired_entry.clone());

    let serialized_json = serde_json::to_string_pretty(&root)
        .map_err(|e| BroomieError::Other(format!("failed serializing MCP JSON config: {e}")))?;
    let serialized = format!("{serialized_json}\n");
    let preview_obj = serde_json::json!({
        container_key: {
            BROOMIE_SERVER_KEY: desired_entry
        }
    });
    let preview_snippet = serde_json::to_string_pretty(&preview_obj)
        .map_err(|e| BroomieError::Other(format!("failed serializing MCP JSON preview: {e}")))?;

    Ok(Some(ConfigMutation {
        serialized,
        preview_snippet,
        already_had_broomie,
    }))
}

fn build_toml_server_table(command: &str, args: &[String]) -> toml::map::Map<String, toml::Value> {
    let mut tbl = toml::map::Map::new();
    tbl.insert(
        "command".to_string(),
        toml::Value::String(command.to_string()),
    );
    tbl.insert(
        "args".to_string(),
        toml::Value::Array(args.iter().cloned().map(toml::Value::String).collect()),
    );
    tbl
}

fn mutate_toml_config(
    raw_existing: Option<&str>,
    config_path: &Path,
    command: &str,
    args: &[String],
    uninstall: bool,
) -> Result<Option<ConfigMutation>, BroomieError> {
    let mut root: toml::Value = match raw_existing {
        Some(raw) if !raw.trim().is_empty() => toml::from_str(raw).map_err(|e| {
            BroomieError::Other(format!(
                "MCP TOML config {} parse error: {e}",
                config_path.display()
            ))
        })?,
        _ => toml::Value::Table(toml::map::Map::new()),
    };

    let root_tbl = root.as_table_mut().ok_or_else(|| {
        BroomieError::Other(format!(
            "MCP TOML config {} root must be a table",
            config_path.display()
        ))
    })?;

    if uninstall {
        let Some(servers) = root_tbl
            .get_mut("mcp_servers")
            .and_then(toml::Value::as_table_mut)
        else {
            return Ok(None);
        };
        if servers.remove(BROOMIE_SERVER_KEY).is_none() {
            return Ok(None);
        }
        let serialized = toml::to_string_pretty(&root)
            .map_err(|e| BroomieError::Other(format!("failed serializing MCP TOML config: {e}")))?;
        let preview_snippet = format!(
            "remove `[mcp_servers.{BROOMIE_SERVER_KEY}]` from {}",
            config_path.display()
        );
        return Ok(Some(ConfigMutation {
            serialized,
            preview_snippet,
            already_had_broomie: true,
        }));
    }

    let desired_tbl = build_toml_server_table(command, args);
    let desired_val = toml::Value::Table(desired_tbl.clone());
    let existing_matches = root_tbl
        .get("mcp_servers")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get(BROOMIE_SERVER_KEY))
        == Some(&desired_val);
    if existing_matches {
        return Ok(None);
    }

    let servers_val = root_tbl
        .entry("mcp_servers".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let servers_tbl = servers_val.as_table_mut().ok_or_else(|| {
        BroomieError::Other(format!(
            "MCP TOML config {} key `mcp_servers` must be a table",
            config_path.display()
        ))
    })?;
    let already_had_broomie = servers_tbl.contains_key(BROOMIE_SERVER_KEY);
    servers_tbl.insert(BROOMIE_SERVER_KEY.to_string(), desired_val.clone());

    let serialized = toml::to_string_pretty(&root)
        .map_err(|e| BroomieError::Other(format!("failed serializing MCP TOML config: {e}")))?;

    let mut preview_servers = toml::map::Map::new();
    preview_servers.insert(BROOMIE_SERVER_KEY.to_string(), desired_val);
    let mut preview_root = toml::map::Map::new();
    preview_root.insert(
        "mcp_servers".to_string(),
        toml::Value::Table(preview_servers),
    );
    let preview_snippet =
        toml::to_string_pretty(&toml::Value::Table(preview_root)).unwrap_or_else(|_| String::new());

    Ok(Some(ConfigMutation {
        serialized,
        preview_snippet,
        already_had_broomie,
    }))
}

fn inspect_configured_broomie(
    config_path: &Path,
    format: McpConfigFormat,
    json_container_key: &str,
) -> (bool, Option<String>) {
    let Ok(meta) = fs::symlink_metadata(config_path) else {
        return (false, None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MCP_CONFIG_BYTES {
        return (false, None);
    }
    let Ok(raw) = fs::read_to_string(config_path) else {
        return (false, None);
    };
    match format {
        McpConfigFormat::Json => {
            let Some(val) = parse_json_lenient(&raw) else {
                return (false, None);
            };
            let Some(srv) = val
                .get(json_container_key)
                .and_then(|c| c.get(BROOMIE_SERVER_KEY))
                .and_then(Value::as_object)
            else {
                return (false, None);
            };
            let args: Vec<String> = srv
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            (true, extract_profile_from_args(&args))
        }
        McpConfigFormat::Toml => {
            let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
                return (false, None);
            };
            let Some(srv) = val
                .get("mcp_servers")
                .and_then(|c| c.get(BROOMIE_SERVER_KEY))
                .and_then(toml::Value::as_table)
            else {
                return (false, None);
            };
            let args: Vec<String> = srv
                .get("args")
                .and_then(toml::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            (true, extract_profile_from_args(&args))
        }
    }
}

fn extract_profile_from_args(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--profile" {
            return iter.next().cloned();
        }
        if let Some(rest) = arg.strip_prefix("--profile=") {
            return Some(rest.to_string());
        }
    }
    if args.iter().any(|a| a == "mcp") {
        Some("full".to_string())
    } else {
        None
    }
}

fn validate_config_target(
    guard: &SafetyGuard,
    home: &Path,
    config_path: &Path,
) -> Result<(), BroomieError> {
    guard.validate_recovery_target(config_path)?;

    // Reject symlinks on the target file itself or any existing path component under `home`.
    if let Ok(rel) = config_path.strip_prefix(home) {
        let mut cursor = home.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cursor)
                && meta.file_type().is_symlink()
            {
                return Err(BroomieError::Other(format!(
                    "refusing to traverse or modify symlink path {}",
                    cursor.display()
                )));
            }
        }
    } else if let Ok(meta) = fs::symlink_metadata(config_path)
        && meta.file_type().is_symlink()
    {
        return Err(BroomieError::Other(format!(
            "refusing to modify symlink config {}",
            config_path.display()
        )));
    }
    Ok(())
}

fn create_cow_timestamped_backup(
    config_path: &Path,
    backup_dir: &Path,
    target_id: &str,
) -> Result<(PathBuf, bool), BroomieError> {
    fs::create_dir_all(backup_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        drop(fs::set_permissions(
            backup_dir,
            fs::Permissions::from_mode(0o700),
        ));
    }

    let file_name = config_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp-config");
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let backup_path = backup_dir.join(format!("{target_id}-{file_name}.{ts}-{pid}-{seq}.bak"));

    let used_cow = try_cow_clone_file(config_path, &backup_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        drop(fs::set_permissions(
            &backup_path,
            fs::Permissions::from_mode(0o600),
        ));
    }
    Ok((backup_path, used_cow))
}

fn write_atomic_config(
    config_path: &Path,
    content: &str,
    orig_perms: Option<&fs::Permissions>,
) -> Result<(), BroomieError> {
    let parent = config_path.parent().ok_or_else(|| {
        BroomieError::Other(format!(
            "MCP config {} has no parent directory",
            config_path.display()
        ))
    })?;
    let base = config_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{base}.broomie-mcp-{pid}-{seq}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = orig_perms.map_or(0o600, |p| {
            let m = p.mode() & 0o777;
            if m == 0 { 0o600 } else { m }
        });
        opts.mode(mode);
    }

    let mut tmp = opts.open(&tmp_path)?;
    if let Err(err) = tmp
        .write_all(content.as_bytes())
        .and_then(|_| tmp.sync_all())
    {
        drop(tmp);
        drop(fs::remove_file(&tmp_path));
        return Err(BroomieError::Io(err));
    }
    drop(tmp);

    if let Some(perms) = orig_perms {
        drop(fs::set_permissions(&tmp_path, perms.clone()));
    }
    if let Err(err) = fs::rename(&tmp_path, config_path) {
        drop(fs::remove_file(&tmp_path));
        return Err(BroomieError::Io(err));
    }
    Ok(())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

/// Parses JSON or JSONC (line `//`, block `/* */` comments, and trailing commas).
fn parse_json_lenient(raw: &str) -> Option<Value> {
    if let Ok(val) = serde_json::from_str::<Value>(raw) {
        return Some(val);
    }
    let stripped_comments = strip_jsonc_comments(raw);
    let cleaned = strip_trailing_commas(&stripped_comments);
    serde_json::from_str::<Value>(&cleaned).ok()
}

fn strip_jsonc_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let ch = bytes[i];
        if in_string {
            if let Some(c) = raw[i..].chars().next() {
                out.push(c);
                i += c.len_utf8();
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_string = false;
                }
            } else {
                break;
            }
            continue;
        }

        if ch == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else if let Some(c) = raw[i..].chars().next() {
            out.push(c);
            i += c.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn strip_trailing_commas(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let Some(c) = raw[i..].chars().next() else {
            break;
        };
        if in_string {
            out.push(c);
            i += c.len_utf8();
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }

        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
        } else if c == ',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'}' || bytes[j] == b']') {
                i += 1;
                continue;
            }
            out.push(c);
            i += 1;
        } else {
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn linux_os() -> OsKind {
        OsKind::Linux(broomie_platform::LinuxDistro::Debian)
    }

    fn macos_os() -> OsKind {
        OsKind::MacOs {
            version: "15.0".to_string(),
        }
    }

    fn windows_os() -> OsKind {
        OsKind::Windows {
            build: "22631".to_string(),
        }
    }

    #[test]
    fn detect_targets_across_linux_macos_and_windows_paths() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let linux_targets = detect_mcp_client_targets(&paths, &linux_os());
        assert_eq!(linux_targets.len(), 7);
        assert!(linux_targets.iter().any(|t| {
            t.target_id == "claude-desktop"
                && t.config_path
                    == paths
                        .home
                        .join(".config")
                        .join("Claude")
                        .join("claude_desktop_config.json")
        }));
        assert!(linux_targets.iter().any(|t| {
            t.target_id == "zed"
                && t.config_path == paths.home.join(".config").join("zed").join("settings.json")
        }));

        let mac_targets = detect_mcp_client_targets(&paths, &macos_os());
        assert!(mac_targets.iter().any(|t| {
            t.target_id == "claude-desktop"
                && t.config_path
                    == paths
                        .home
                        .join("Library")
                        .join("Application Support")
                        .join("Claude")
                        .join("claude_desktop_config.json")
        }));

        let win_targets = detect_mcp_client_targets(&paths, &windows_os());
        assert!(win_targets.iter().any(|t| {
            t.target_id == "zed"
                && t.config_path
                    == paths
                        .home
                        .join("AppData")
                        .join("Roaming")
                        .join("Zed")
                        .join("settings.json")
        }));
    }

    #[test]
    fn install_dry_run_creates_zero_files_and_install_creates_cow_backup_then_uninstalls_cleanly() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join(".cursor")).expect("mkdir .cursor");
        fs::create_dir_all(home.join(".codex")).expect("mkdir .codex");
        fs::create_dir_all(home.join(".config/zed")).expect("mkdir zed");
        fs::create_dir_all(home.join(".gemini/antigravity")).expect("mkdir antigravity");

        let cursor_cfg = home.join(".cursor/mcp.json");
        fs::write(
            &cursor_cfg,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "other": { "command": "npx", "args": ["-y", "other-mcp"] }
                }
            }))
            .expect("json"),
        )
        .expect("write cursor");

        let codex_cfg = home.join(".codex/config.toml");
        fs::write(
            &codex_cfg,
            "[mcp_servers.other]\ncommand = \"node\"\nargs = [\"server.js\"]\n",
        )
        .expect("write codex");

        let zed_cfg = home.join(".config/zed/settings.json");
        fs::write(
            &zed_cfg,
            "{\n  // User Zed comment\n  \"theme\": \"One Dark\",\n}\n",
        )
        .expect("write zed jsonc");

        let paths = StandardPaths::for_home(home.clone());
        let os = linux_os();

        // 1. Dry run leaves configs untouched and creates no backups.
        let dry_req = McpInstallRequest {
            selection: McpClientSelection::All,
            profile: "dev".to_string(),
            dry_run: true,
            uninstall: false,
            command_override: Some("/usr/local/bin/broomie".to_string()),
        };
        let dry_report = install_mcp_client_configs(&paths, &os, &dry_req).expect("dry run");
        assert!(dry_report.dry_run);
        assert!(!paths.data_dir.join("backups/mcp").exists());
        assert!(
            dry_report
                .targets
                .iter()
                .any(|t| t.target_id == "cursor" && t.outcome == McpInstallOutcome::WouldInstall)
        );
        assert!(dry_report.targets.iter().any(
            |t| t.target_id == "windsurf" && t.outcome == McpInstallOutcome::SkippedNotDetected
        ));

        // 2. Real install updates existing configs with CoW/timestamped backups and creates antigravity config.
        let install_req = McpInstallRequest {
            dry_run: false,
            ..dry_req
        };
        let report = install_mcp_client_configs(&paths, &os, &install_req).expect("install");

        let cursor_res = report
            .targets
            .iter()
            .find(|t| t.target_id == "cursor")
            .expect("cursor result");
        assert_eq!(cursor_res.outcome, McpInstallOutcome::Installed);
        assert!(cursor_res.backup_path.as_ref().is_some_and(|p| p.is_file()));

        let cursor_val: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_cfg).expect("read cursor"))
                .expect("parse cursor");
        assert!(cursor_val["mcpServers"]["other"].is_object());
        assert_eq!(
            cursor_val["mcpServers"]["broomie"]["command"],
            "/usr/local/bin/broomie"
        );
        assert_eq!(
            cursor_val["mcpServers"]["broomie"]["args"],
            serde_json::json!(["mcp", "--profile", "dev"])
        );

        let codex_val: toml::Value =
            toml::from_str(&fs::read_to_string(&codex_cfg).expect("read codex"))
                .expect("parse codex");
        assert!(codex_val["mcp_servers"]["other"].is_table());
        assert_eq!(
            codex_val["mcp_servers"]["broomie"]["command"].as_str(),
            Some("/usr/local/bin/broomie")
        );

        let zed_val: Value = serde_json::from_str(&fs::read_to_string(&zed_cfg).expect("read zed"))
            .expect("parse zed");
        assert_eq!(zed_val["theme"], "One Dark");
        assert_eq!(
            zed_val["context_servers"]["broomie"]["args"],
            serde_json::json!(["mcp", "--profile", "dev"])
        );

        let agy_cfg = home.join(".gemini/antigravity/mcp_config.json");
        assert!(agy_cfg.is_file());

        // 3. Re-running with same profile is idempotent (`AlreadyUpToDate`).
        let rerun = install_mcp_client_configs(&paths, &os, &install_req).expect("rerun");
        assert!(
            rerun
                .targets
                .iter()
                .filter(|t| t.outcome != McpInstallOutcome::SkippedNotDetected)
                .all(|t| t.outcome == McpInstallOutcome::AlreadyUpToDate)
        );

        // 4. Uninstall removes only `broomie` while preserving `other` and creating backups.
        let uninstall_req = McpInstallRequest {
            selection: McpClientSelection::All,
            profile: "dev".to_string(),
            dry_run: false,
            uninstall: true,
            command_override: Some("/usr/local/bin/broomie".to_string()),
        };
        let un_report = install_mcp_client_configs(&paths, &os, &uninstall_req).expect("uninstall");
        assert!(
            un_report
                .targets
                .iter()
                .any(|t| t.target_id == "cursor" && t.outcome == McpInstallOutcome::Uninstalled)
        );

        let cursor_after: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_cfg).expect("read cursor"))
                .expect("parse cursor");
        assert!(cursor_after["mcpServers"]["other"].is_object());
        assert!(cursor_after["mcpServers"].get("broomie").is_none());

        let codex_after: toml::Value =
            toml::from_str(&fs::read_to_string(&codex_cfg).expect("read codex"))
                .expect("parse codex");
        assert!(codex_after["mcp_servers"]["other"].is_table());
        assert!(codex_after["mcp_servers"].get("broomie").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn install_rejects_symlink_config_targets() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join(".cursor")).expect("mkdir .cursor");
        let decoy = tmp.path().join("decoy.json");
        fs::write(&decoy, "{}").expect("write decoy");
        std::os::unix::fs::symlink(&decoy, home.join(".cursor/mcp.json")).expect("symlink");

        let paths = StandardPaths::for_home(home);
        let req = McpInstallRequest {
            selection: McpClientSelection::Client(McpClientKind::Cursor),
            profile: "core".to_string(),
            dry_run: false,
            uninstall: false,
            command_override: Some("broomie".to_string()),
        };
        let err = install_mcp_client_configs(&paths, &linux_os(), &req)
            .expect_err("symlink config must be rejected");
        assert!(err.to_string().contains("symlink"));
    }

    #[test]
    fn jsonc_stripper_preserves_urls_and_strips_comments() {
        let src = "{\n  // header\n  \"url\": \"https://example.com/a/*b*/\",\n  /* block */ \"k\": [1, 2,],\n}\n";
        let val = parse_json_lenient(src).expect("parse jsonc");
        assert_eq!(val["url"], "https://example.com/a/*b*/");
        assert_eq!(val["k"], serde_json::json!([1, 2]));
    }
}
