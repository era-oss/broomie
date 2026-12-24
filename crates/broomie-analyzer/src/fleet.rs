//! Zero-port multi-host homelab fleet inventory, discovery importers, and SSH-stdio JSON
//! orchestration.
//!
//! Designed for zero open listening ports on managed nodes:
//! - Declarative [`FleetInventory`] (`fleet.toml`) plus read-only importers for `~/.ssh/config`
//!   ([`import_ssh_config`]) and `tailscale status --json` ([`import_tailscale_status_json`]).
//! - [`SshStdioFleetTransport`] invokes `ssh -o BatchMode=yes -o ConnectTimeout=10 ... -- <target> <broomie> --json <subcmd>`
//!   with strict host-key verification and option/shell-injection validation.
//! - Automatically falls back to agentless [`crate::remote_ssh`] inspection when a target returns
//!   exit `127` / `broomie` not installed.

use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;
use crate::remote_ssh::{
    RemoteSshScanReport, RemoteSshTarget, SshCommandOutput, SshCommandRunner, SystemSshRunner,
    scan_remote_disk_ssh_with_runner,
};

/// Default maximum parallel SSH fleet workers.
pub const DEFAULT_FLEET_MAX_CONCURRENCY: usize = 8;
/// Hard ceiling for parallel SSH fleet workers.
pub const MAX_FLEET_MAX_CONCURRENCY: usize = 64;
/// Default per-host SSH command timeout in seconds.
pub const DEFAULT_FLEET_TIMEOUT_SECS: u64 = 30;
/// Default remote `broomie` binary name on managed fleet nodes.
pub const DEFAULT_REMOTE_BROOMIE_BIN: &str = "broomie";
/// Maximum accepted `fleet.toml` / `~/.ssh/config` / `tailscale status --json` input size (4 MiB).
pub const MAX_FLEET_CONFIG_BYTES: usize = 4 * 1024 * 1024;
/// Maximum structured JSON stdout size per host (`16 MiB`).
pub const MAX_FLEET_STDOUT_BYTES: usize = 16 * 1024 * 1024;

const SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '(', ')', '{', '}', '<', '>', '*', '?', '!', '\\', '\'', '"', '~',
    '#', '\0',
];

const fn default_max_concurrency() -> usize {
    DEFAULT_FLEET_MAX_CONCURRENCY
}

const fn default_timeout_secs() -> u64 {
    DEFAULT_FLEET_TIMEOUT_SECS
}

fn contains_forbidden_token_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || SHELL_METACHARS.contains(&c))
}

fn validate_fleet_id(id: &str) -> Result<(), AnalyzerError> {
    if id.is_empty() {
        return Err(AnalyzerError::ParseError(
            "fleet host id must not be empty".to_string(),
        ));
    }
    if id.starts_with('-') {
        return Err(AnalyzerError::ParseError(format!(
            "fleet host id '{id}' must not start with '-' (option injection rejected)"
        )));
    }
    if contains_forbidden_token_chars(id)
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AnalyzerError::ParseError(format!(
            "fleet host id '{id}' contains unsupported characters"
        )));
    }
    Ok(())
}

fn validate_ssh_user(user: &str) -> Result<(), AnalyzerError> {
    if user.is_empty() {
        return Err(AnalyzerError::ParseError(
            "SSH user must not be empty".to_string(),
        ));
    }
    if user.starts_with('-') {
        return Err(AnalyzerError::ParseError(format!(
            "SSH user '{user}' must not start with '-' (option injection rejected)"
        )));
    }
    if contains_forbidden_token_chars(user)
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AnalyzerError::ParseError(format!(
            "SSH user '{user}' contains unsupported characters"
        )));
    }
    Ok(())
}

fn validate_ssh_host_or_ip(host: &str) -> Result<(), AnalyzerError> {
    if host.is_empty() {
        return Err(AnalyzerError::ParseError(
            "SSH target host must not be empty".to_string(),
        ));
    }
    if host.starts_with('-') {
        return Err(AnalyzerError::ParseError(format!(
            "SSH target '{host}' must not start with '-' (option injection rejected)"
        )));
    }
    if contains_forbidden_token_chars(host) {
        return Err(AnalyzerError::ParseError(format!(
            "SSH target '{host}' contains forbidden whitespace, control, or shell characters"
        )));
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
            .parse::<Ipv6Addr>()
            .map_err(|_| AnalyzerError::ParseError(format!("invalid IPv6 SSH target '{host}'")))?;
        return Ok(());
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return Ok(());
    }
    if host.starts_with('.')
        || host.contains("..")
        || host.contains('[')
        || host.contains(']')
        || host.contains('/')
        || host.contains(':')
        || host.contains('@')
    {
        return Err(AnalyzerError::ParseError(format!(
            "SSH target '{host}' is malformed"
        )));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(AnalyzerError::ParseError(format!(
            "SSH target '{host}' contains unsupported characters"
        )));
    }
    Ok(())
}

/// Validates an SSH target string (`host` or `user@host`, including IPv6) against option/shell injection.
pub fn validate_ssh_target(target: &str) -> Result<(), AnalyzerError> {
    if let Some((user, host)) = target.split_once('@') {
        validate_ssh_user(user)?;
        validate_ssh_host_or_ip(host)?;
        Ok(())
    } else {
        validate_ssh_host_or_ip(target)
    }
}

fn validate_proxy_jump(jump: &str) -> Result<(), AnalyzerError> {
    if jump.is_empty() {
        return Err(AnalyzerError::ParseError(
            "proxy_jump must not be empty".to_string(),
        ));
    }
    if jump.starts_with('-') || contains_forbidden_token_chars(jump) {
        return Err(AnalyzerError::ParseError(format!(
            "proxy_jump '{jump}' rejected (option/shell injection check)"
        )));
    }
    for hop in jump.split(',') {
        if hop.is_empty() {
            return Err(AnalyzerError::ParseError(
                "proxy_jump contains empty hop".to_string(),
            ));
        }
        let (target_part, port_part) = if let Some(rest) = hop.strip_prefix('[') {
            let Some((v6, after)) = rest.split_once(']') else {
                return Err(AnalyzerError::ParseError(format!(
                    "unclosed IPv6 bracket in proxy_jump '{hop}'"
                )));
            };
            validate_ssh_host_or_ip(v6)?;
            if let Some(p) = after.strip_prefix(':') {
                ("", Some(p))
            } else if after.is_empty() {
                ("", None)
            } else {
                return Err(AnalyzerError::ParseError(format!(
                    "malformed IPv6 proxy_jump hop '{hop}'"
                )));
            }
        } else if let Some((lhs, p)) = hop.rsplit_once(':') {
            (lhs, Some(p))
        } else {
            (hop, None)
        };
        if !target_part.is_empty() {
            validate_ssh_target(target_part)?;
        }
        if let Some(p_str) = port_part {
            let port = p_str.parse::<u16>().map_err(|_| {
                AnalyzerError::ParseError(format!("invalid proxy_jump port '{p_str}'"))
            })?;
            if port == 0 {
                return Err(AnalyzerError::ParseError(
                    "proxy_jump port 0 is not allowed".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_identity_file(path: &str) -> Result<(), AnalyzerError> {
    if path.is_empty() {
        return Err(AnalyzerError::ParseError(
            "identity_file must not be empty".to_string(),
        ));
    }
    if path.starts_with('-') {
        return Err(AnalyzerError::ParseError(format!(
            "identity_file '{path}' must not start with '-' (option injection rejected)"
        )));
    }
    // OpenSSH natively expands a leading `~/` in `IdentityFile` without a shell.
    let rest = path.strip_prefix("~/").unwrap_or(path);
    if rest.is_empty()
        || rest
            .chars()
            .any(|c| c.is_control() || SHELL_METACHARS.contains(&c))
    {
        return Err(AnalyzerError::ParseError(format!(
            "identity_file '{path}' contains control or shell metacharacters"
        )));
    }
    Ok(())
}

/// Validates a fleet tag token (`[A-Za-z0-9_.:/-]`, never starting with `-`).
pub fn validate_fleet_tag(tag: &str) -> Result<(), AnalyzerError> {
    if tag.is_empty() {
        return Err(AnalyzerError::ParseError(
            "fleet tag must not be empty".to_string(),
        ));
    }
    if tag.starts_with('-') {
        return Err(AnalyzerError::ParseError(format!(
            "fleet tag '{tag}' must not start with '-' (option injection rejected)"
        )));
    }
    if contains_forbidden_token_chars(tag)
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
    {
        return Err(AnalyzerError::ParseError(format!(
            "fleet tag '{tag}' contains unsupported characters"
        )));
    }
    Ok(())
}

fn validate_remote_broomie_bin(bin: &str) -> Result<(), AnalyzerError> {
    if bin.is_empty() {
        return Err(AnalyzerError::ParseError(
            "remote_broomie_bin must not be empty".to_string(),
        ));
    }
    if bin.starts_with('-') {
        return Err(AnalyzerError::ParseError(format!(
            "remote_broomie_bin '{bin}' must not start with '-' (option injection rejected)"
        )));
    }
    if contains_forbidden_token_chars(bin)
        || bin.split('/').any(|seg| seg == "..")
        || !bin
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(AnalyzerError::ParseError(format!(
            "remote_broomie_bin '{bin}' contains unsafe characters or traversal"
        )));
    }
    Ok(())
}

fn validate_remote_scan_path(path: &str) -> Result<(), AnalyzerError> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(AnalyzerError::ParseError(format!(
            "fleet scan_path '{path}' must be an absolute path starting with '/'"
        )));
    }
    if contains_forbidden_token_chars(path)
        || path.chars().any(|c| matches!(c, '[' | ']' | '^' | '='))
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(AnalyzerError::ParseError(format!(
            "fleet scan_path '{path}' contains unsafe characters or traversal"
        )));
    }
    Ok(())
}

fn validate_subcommand_token(tok: &str) -> Result<(), AnalyzerError> {
    if tok.is_empty() {
        return Err(AnalyzerError::ParseError(
            "remote broomie subcommand token must not be empty".to_string(),
        ));
    }
    if contains_forbidden_token_chars(tok)
        || !tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '='))
    {
        return Err(AnalyzerError::ParseError(format!(
            "remote subcommand token '{tok}' contains forbidden characters"
        )));
    }
    Ok(())
}

/// A single managed host in a declarative [`FleetInventory`] (`fleet.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetHost {
    /// Unique stable host identifier used for `--host` filtering and reports.
    pub id: String,
    /// SSH hostname, IPv4/IPv6 address, MagicDNS FQDN, or `user@host`.
    pub ssh_target: String,
    /// Optional SSH login username (overrides any `user@` in `ssh_target`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional SSH TCP port (`1..=65535`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional SSH bastion/jump host (`-J`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    /// Optional SSH private key path (`-i`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// Logical host tags (e.g. `["homelab", "nas", "linux"]`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Remote `broomie` executable path/name (defaults to `"broomie"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_broomie_bin: Option<String>,
    /// Optional absolute path inspected when falling back to agentless `remote_ssh` mode (defaults to `"/"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_path: Option<String>,
}

impl FleetHost {
    /// Validates every field of this [`FleetHost`] against SSH option and shell injection.
    pub fn validate(&self) -> Result<(), AnalyzerError> {
        validate_fleet_id(&self.id)?;
        validate_ssh_target(&self.ssh_target)?;
        if let Some(ref user) = self.user {
            validate_ssh_user(user)?;
        }
        if let Some(port) = self.port
            && port == 0
        {
            return Err(AnalyzerError::ParseError(format!(
                "fleet host '{}' port 0 is not allowed",
                self.id
            )));
        }
        if let Some(ref jump) = self.proxy_jump {
            validate_proxy_jump(jump)?;
        }
        if let Some(ref id_file) = self.identity_file {
            validate_identity_file(id_file)?;
        }
        for tag in &self.tags {
            validate_fleet_tag(tag)?;
        }
        if let Some(ref bin) = self.remote_broomie_bin {
            validate_remote_broomie_bin(bin)?;
        }
        if let Some(ref sp) = self.scan_path {
            validate_remote_scan_path(sp)?;
        }
        Ok(())
    }

    /// Returns the effective `user@host` or `host` SSH destination string.
    #[must_use]
    pub fn ssh_destination(&self) -> String {
        let host_part = self
            .ssh_target
            .split_once('@')
            .map_or(self.ssh_target.as_str(), |(_, h)| h);
        match &self.user {
            Some(user) => format!("{user}@{host_part}"),
            None => self.ssh_target.clone(),
        }
    }

    /// Returns the effective remote `broomie` binary name/path.
    #[must_use]
    pub fn effective_remote_bin(&self) -> &str {
        self.remote_broomie_bin
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_REMOTE_BROOMIE_BIN)
    }

    /// Returns the effective remote scan path for agentless fallback (`"/"` by default).
    #[must_use]
    pub fn effective_scan_path(&self) -> &str {
        self.scan_path
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
    }

    /// Returns `true` when this host has `tag` (ASCII case-insensitive).
    #[must_use]
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
    }
}

/// Declarative multi-host homelab fleet configuration (`fleet.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetInventory {
    /// Configured fleet hosts (`[[hosts]]` or `[[host]]` in TOML).
    #[serde(default, alias = "host")]
    pub hosts: Vec<FleetHost>,
    /// Bounded worker pool concurrency (`1..=64`, defaults to 8).
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// Per-host SSH execution wall-clock timeout in seconds (defaults to 30).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for FleetInventory {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            max_concurrency: DEFAULT_FLEET_MAX_CONCURRENCY,
            timeout_secs: DEFAULT_FLEET_TIMEOUT_SECS,
        }
    }
}

impl FleetInventory {
    /// Parses a `fleet.toml` string and validates all host entries and bounds.
    pub fn parse_toml(raw: &str) -> Result<Self, AnalyzerError> {
        if raw.len() > MAX_FLEET_CONFIG_BYTES {
            return Err(AnalyzerError::ParseError(format!(
                "fleet.toml exceeds {} byte limit",
                MAX_FLEET_CONFIG_BYTES
            )));
        }
        let inv: Self = toml::from_str(raw)
            .map_err(|e| AnalyzerError::ParseError(format!("invalid fleet.toml: {e}")))?;
        inv.validate()?;
        Ok(inv)
    }

    /// Loads and validates a `fleet.toml` file from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, AnalyzerError> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > MAX_FLEET_CONFIG_BYTES as u64 {
            return Err(AnalyzerError::ParseError(format!(
                "{} exceeds {} byte limit",
                path.display(),
                MAX_FLEET_CONFIG_BYTES
            )));
        }
        let raw = std::fs::read_to_string(path)?;
        Self::parse_toml(&raw)
    }

    /// Serializes this [`FleetInventory`] as TOML.
    pub fn to_toml_string(&self) -> Result<String, AnalyzerError> {
        toml::to_string_pretty(self)
            .map_err(|e| AnalyzerError::ParseError(format!("failed to serialize fleet.toml: {e}")))
    }

    /// Validates inventory concurrency/timeout limits, unique host IDs, and every [`FleetHost`].
    pub fn validate(&self) -> Result<(), AnalyzerError> {
        if self.max_concurrency == 0 || self.max_concurrency > MAX_FLEET_MAX_CONCURRENCY {
            return Err(AnalyzerError::ParseError(format!(
                "fleet max_concurrency must be in 1..={MAX_FLEET_MAX_CONCURRENCY}"
            )));
        }
        if self.timeout_secs == 0 {
            return Err(AnalyzerError::ParseError(
                "fleet timeout_secs must be >= 1".to_string(),
            ));
        }
        let mut seen_ids = HashSet::new();
        for host in &self.hosts {
            host.validate()?;
            if !seen_ids.insert(host.id.clone()) {
                return Err(AnalyzerError::ParseError(format!(
                    "duplicate fleet host id '{}'",
                    host.id
                )));
            }
        }
        Ok(())
    }

    /// Merges discovered hosts, skipping any entry whose `id` already exists in `self.hosts`.
    pub fn merge_hosts(&mut self, hosts: Vec<FleetHost>) -> Result<(), AnalyzerError> {
        let mut existing: HashSet<String> = self.hosts.iter().map(|h| h.id.clone()).collect();
        for host in hosts {
            host.validate()?;
            if existing.insert(host.id.clone()) {
                self.hosts.push(host);
            }
        }
        Ok(())
    }

    /// Filters inventory hosts by optional `--host` (`id` or `ssh_target`) and `--tag`.
    pub fn filter(
        &self,
        host_filter: Option<&str>,
        tag_filter: Option<&str>,
    ) -> Result<Vec<FleetHost>, AnalyzerError> {
        if let Some(hf) = host_filter {
            validate_fleet_id(hf)?;
        }
        if let Some(tf) = tag_filter {
            validate_fleet_tag(tf)?;
        }
        Ok(self
            .hosts
            .iter()
            .filter(|h| {
                host_filter.is_none_or(|hf| h.id == hf || h.ssh_target == hf)
                    && tag_filter.is_none_or(|tf| h.has_tag(tf))
            })
            .cloned()
            .collect())
    }
}

fn strip_ssh_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_ssh_directive(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = trimmed[..split_idx].trim();
    let rest = trimmed[split_idx + 1..]
        .trim_start_matches([' ', '\t', '='])
        .trim();
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    let val = rest
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(rest);
    Some((key, val))
}

fn is_ssh_wildcard_pattern(pat: &str) -> bool {
    pat.is_empty() || pat.contains('*') || pat.contains('?') || pat.starts_with('!')
}

/// Parses OpenSSH config text (`~/.ssh/config`) into [`FleetHost`] entries, extracting `Host`,
/// `HostName`, `User`, `Port`, `ProxyJump`, and `IdentityFile` while skipping wildcard patterns.
pub fn parse_ssh_config(raw: &str) -> Result<Vec<FleetHost>, AnalyzerError> {
    if raw.len() > MAX_FLEET_CONFIG_BYTES {
        return Err(AnalyzerError::ParseError(format!(
            "ssh config exceeds {} byte limit",
            MAX_FLEET_CONFIG_BYTES
        )));
    }

    #[derive(Default)]
    struct Block {
        aliases: Vec<String>,
        hostname: Option<String>,
        user: Option<String>,
        port: Option<u16>,
        proxy_jump: Option<String>,
        identity_file: Option<String>,
    }

    let mut blocks: Vec<Block> = Vec::new();
    let mut current: Option<Block> = None;
    let mut in_match_block = false;

    for raw_line in raw.lines() {
        let clean = strip_ssh_comment(raw_line);
        let Some((key, val)) = split_ssh_directive(clean) else {
            continue;
        };
        if key.eq_ignore_ascii_case("Match") {
            if let Some(blk) = current.take() {
                blocks.push(blk);
            }
            in_match_block = true;
            continue;
        }
        if key.eq_ignore_ascii_case("Host") {
            if let Some(blk) = current.take() {
                blocks.push(blk);
            }
            in_match_block = false;
            let aliases: Vec<String> = val
                .split_whitespace()
                .filter(|p| !is_ssh_wildcard_pattern(p))
                .map(str::to_string)
                .collect();
            current = if aliases.is_empty() {
                None
            } else {
                Some(Block {
                    aliases,
                    ..Block::default()
                })
            };
            continue;
        }

        if in_match_block {
            continue;
        }
        let Some(blk) = current.as_mut() else {
            continue;
        };

        if key.eq_ignore_ascii_case("HostName") {
            if blk.hostname.is_none() {
                blk.hostname = Some(val.to_string());
            }
        } else if key.eq_ignore_ascii_case("User") {
            if blk.user.is_none() {
                blk.user = Some(val.to_string());
            }
        } else if key.eq_ignore_ascii_case("Port") {
            if blk.port.is_none() {
                let port = val.parse::<u16>().map_err(|_| {
                    AnalyzerError::ParseError(format!("invalid SSH config Port '{val}'"))
                })?;
                if port == 0 {
                    return Err(AnalyzerError::ParseError(
                        "SSH config Port 0 is not allowed".to_string(),
                    ));
                }
                blk.port = Some(port);
            }
        } else if key.eq_ignore_ascii_case("ProxyJump") {
            if blk.proxy_jump.is_none() && !val.eq_ignore_ascii_case("none") {
                blk.proxy_jump = Some(val.to_string());
            }
        } else if key.eq_ignore_ascii_case("IdentityFile")
            && blk.identity_file.is_none()
            && !val.eq_ignore_ascii_case("none")
        {
            blk.identity_file = Some(val.to_string());
        }
    }
    if let Some(blk) = current.take() {
        blocks.push(blk);
    }

    let mut hosts = Vec::new();
    let mut seen_ids = HashSet::new();
    for blk in blocks {
        for alias in blk.aliases {
            if !seen_ids.insert(alias.clone()) {
                continue;
            }
            let ssh_target = blk.hostname.clone().unwrap_or_else(|| alias.clone());
            let host = FleetHost {
                id: alias,
                ssh_target,
                user: blk.user.clone(),
                port: blk.port,
                proxy_jump: blk.proxy_jump.clone(),
                identity_file: blk.identity_file.clone(),
                tags: vec!["ssh-config".to_string()],
                remote_broomie_bin: None,
                scan_path: None,
            };
            host.validate()?;
            hosts.push(host);
        }
    }
    Ok(hosts)
}

/// Imports [`FleetHost`] entries from an OpenSSH config file (e.g. `~/.ssh/config`).
pub fn import_ssh_config(path: &Path) -> Result<Vec<FleetHost>, AnalyzerError> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_FLEET_CONFIG_BYTES as u64 {
        return Err(AnalyzerError::ParseError(format!(
            "{} exceeds {} byte limit",
            path.display(),
            MAX_FLEET_CONFIG_BYTES
        )));
    }
    let raw = std::fs::read_to_string(path)?;
    parse_ssh_config(&raw)
}

#[derive(Debug, Deserialize)]
struct TailscaleStatusDoc {
    #[serde(rename = "Peer", default)]
    peer: std::collections::BTreeMap<String, TailscalePeerDoc>,
}

#[derive(Debug, Deserialize)]
struct TailscalePeerDoc {
    #[serde(rename = "HostName", default)]
    host_name: Option<String>,
    #[serde(rename = "DNSName", default)]
    dns_name: Option<String>,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "OS", default)]
    os: Option<String>,
    #[serde(rename = "Online", default)]
    online: Option<bool>,
    #[serde(rename = "Tags", default)]
    tags: Vec<String>,
}

/// Imports online Tailscale peers from `tailscale status --json` output into [`FleetHost`]s.
///
/// Extracts `DNSName` (stripping trailing `.`) or `TailscaleIPs`, assigns `"tailscale"`,
/// normalized OS tag (e.g. `"linux"`), and any Tailscale ACL tags (`"tag:homelab"` -> `"homelab"`).
pub fn import_tailscale_status_json(json: &str) -> Result<Vec<FleetHost>, AnalyzerError> {
    if json.len() > MAX_FLEET_CONFIG_BYTES {
        return Err(AnalyzerError::ParseError(format!(
            "tailscale status JSON exceeds {} byte limit",
            MAX_FLEET_CONFIG_BYTES
        )));
    }
    let doc: TailscaleStatusDoc = serde_json::from_str(json)
        .map_err(|e| AnalyzerError::ParseError(format!("invalid tailscale status JSON: {e}")))?;

    let mut hosts = Vec::new();
    let mut seen_ids = HashSet::new();

    for peer in doc.peer.values() {
        if peer.online != Some(true) {
            continue;
        }
        let dns_clean = peer
            .dns_name
            .as_deref()
            .map(|s| s.trim().trim_end_matches('.'))
            .filter(|s| !s.is_empty());
        let first_ip = peer
            .tailscale_ips
            .iter()
            .find(|ip| !ip.contains(':'))
            .or_else(|| peer.tailscale_ips.first())
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let host_name = peer
            .host_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let Some(ssh_target) = dns_clean.or(first_ip).or(host_name) else {
            continue;
        };
        let raw_id = host_name
            .or_else(|| dns_clean.and_then(|d| d.split('.').next()))
            .unwrap_or(ssh_target);
        if !seen_ids.insert(raw_id.to_string()) {
            continue;
        }

        let mut tags = vec!["tailscale".to_string()];
        if let Some(os_str) = peer.os.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let os_tag = os_str.to_ascii_lowercase();
            if !tags.contains(&os_tag) {
                tags.push(os_tag);
            }
        }
        for raw_tag in &peer.tags {
            let cleaned = raw_tag
                .trim()
                .strip_prefix("tag:")
                .unwrap_or(raw_tag.trim());
            if !cleaned.is_empty() && !tags.iter().any(|t| t == cleaned) {
                tags.push(cleaned.to_string());
            }
        }

        let host = FleetHost {
            id: raw_id.to_string(),
            ssh_target: ssh_target.to_string(),
            user: None,
            port: None,
            proxy_jump: None,
            identity_file: None,
            tags,
            remote_broomie_bin: None,
            scan_path: None,
        };
        host.validate()?;
        hosts.push(host);
    }

    Ok(hosts)
}

/// Transport mode used to inspect a fleet node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetTransportMode {
    /// Structured JSON emitted over SSH-stdio by remote `broomie --json <subcmd>`.
    StructuredJson,
    /// Agentless fallback via [`crate::remote_ssh`] when `broomie` is not installed on the node.
    AgentlessFallback,
}

/// Raw stdout/stderr captured from an SSH-stdio `broomie --json` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetExecOutput {
    /// Remote process exit code (`127` triggers agentless fallback).
    pub status_code: i32,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr text.
    pub stderr: String,
    /// `true` if stdout hit the byte cap.
    pub truncated: bool,
}

/// Transport abstraction for zero-port multi-host fleet orchestration.
pub trait FleetTransport: Send + Sync {
    /// Executes `broomie --json <subcommand_args...>` over SSH-stdio on `host`.
    fn exec_broomie_json(
        &self,
        host: &FleetHost,
        subcommand_args: &[&str],
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<FleetExecOutput, AnalyzerError>;

    /// Executes an agentless read-only disk scan via `remote_ssh.rs` when `broomie` is absent.
    fn exec_agentless_scan(
        &self,
        host: &FleetHost,
        remote_path: &str,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<RemoteSshScanReport, AnalyzerError>;
}

/// Zero-port production [`FleetTransport`] executing `ssh -o BatchMode=yes -o ConnectTimeout=10 ...`
/// over stdio with an injectable [`SshCommandRunner`].
pub struct SshStdioFleetTransport {
    runner: Arc<dyn SshCommandRunner>,
    control_dir: Option<Arc<crate::remote_ssh::SshControlMasterDir>>,
    is_system: bool,
}

impl std::fmt::Debug for SshStdioFleetTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshStdioFleetTransport")
            .finish_non_exhaustive()
    }
}

impl SshStdioFleetTransport {
    /// Creates a [`SshStdioFleetTransport`] backed by `SystemSshRunner` with per-transport
    /// OpenSSH `ControlMaster` multiplexing when supported by the OS.
    #[must_use]
    pub fn system(timeout: Duration) -> Self {
        Self {
            runner: Arc::new(SystemSshRunner { timeout }),
            control_dir: crate::remote_ssh::SshControlMasterDir::create().map(Arc::new),
            is_system: true,
        }
    }

    /// Creates a [`SshStdioFleetTransport`] backed by an injectable [`SshCommandRunner`].
    #[must_use]
    pub fn with_runner(runner: Arc<dyn SshCommandRunner>) -> Self {
        Self {
            runner,
            control_dir: None,
            is_system: false,
        }
    }

    /// Builds hardened non-shell `ssh` argument vector for `broomie --json <subcommand_args...>`.
    ///
    /// Strictly validates `host` and every `subcommand_args` token against option/shell injection,
    /// preserves strict host-key checking, and places `--` before the destination.
    pub fn build_ssh_broomie_args(
        host: &FleetHost,
        subcommand_args: &[&str],
    ) -> Result<Vec<String>, AnalyzerError> {
        host.validate()?;
        if subcommand_args.is_empty() {
            return Err(AnalyzerError::ParseError(
                "remote broomie subcommand must not be empty".to_string(),
            ));
        }
        for arg in subcommand_args {
            validate_subcommand_token(arg)?;
        }

        let mut args = vec![
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "ConnectTimeout=10".to_string(),
            "-o".to_string(),
            "ClearAllForwardings=yes".to_string(),
        ];
        if let Some(port) = host.port {
            args.push("-p".to_string());
            args.push(port.to_string());
        }
        if let Some(ref jump) = host.proxy_jump {
            args.push("-J".to_string());
            args.push(jump.clone());
        }
        if let Some(ref id_file) = host.identity_file {
            args.push("-i".to_string());
            args.push(id_file.clone());
        }
        args.push("--".to_string());
        args.push(host.ssh_destination());
        args.push(host.effective_remote_bin().to_string());
        args.push("--json".to_string());
        for arg in subcommand_args {
            args.push((*arg).to_string());
        }
        Ok(args)
    }

    fn build_remote_ssh_target(
        host: &FleetHost,
        remote_path: &str,
    ) -> Result<RemoteSshTarget, AnalyzerError> {
        host.validate()?;
        validate_remote_scan_path(remote_path)?;
        let dest = host.ssh_destination();
        let uri = if let Some(port) = host.port {
            format!("ssh://{dest}:{port}{remote_path}")
        } else {
            format!("ssh://{dest}{remote_path}")
        };
        RemoteSshTarget::parse(&uri)
    }
}

impl FleetTransport for SshStdioFleetTransport {
    fn exec_broomie_json(
        &self,
        host: &FleetHost,
        subcommand_args: &[&str],
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<FleetExecOutput, AnalyzerError> {
        let mut args = Self::build_ssh_broomie_args(host, subcommand_args)?;
        if let Some(ref cm) = self.control_dir {
            cm.prepend_ssh_control_args(&mut args);
        }
        let out: SshCommandOutput = if self.is_system && !timeout.is_zero() {
            let runner = SystemSshRunner { timeout };
            runner.run_ssh(&args, MAX_FLEET_STDOUT_BYTES, cancel)?
        } else {
            self.runner.run_ssh(&args, MAX_FLEET_STDOUT_BYTES, cancel)?
        };
        Ok(FleetExecOutput {
            status_code: out.status_code,
            stdout: out.stdout,
            stderr: out.stderr,
            truncated: out.truncated,
        })
    }

    fn exec_agentless_scan(
        &self,
        host: &FleetHost,
        remote_path: &str,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<RemoteSshScanReport, AnalyzerError> {
        let target = Self::build_remote_ssh_target(host, remote_path)?;
        let control_dir = self.control_dir.clone();
        struct MuxRunner<'a> {
            inner: &'a dyn SshCommandRunner,
            control_dir: Option<Arc<crate::remote_ssh::SshControlMasterDir>>,
            override_timeout: Option<Duration>,
        }
        impl SshCommandRunner for MuxRunner<'_> {
            fn run_ssh(
                &self,
                args: &[String],
                max_stdout_bytes: usize,
                cancel: &CancellationToken,
            ) -> Result<SshCommandOutput, AnalyzerError> {
                let mut owned_args;
                let pass_args = if let Some(ref cm) = self.control_dir {
                    owned_args = args.to_vec();
                    cm.prepend_ssh_control_args(&mut owned_args);
                    owned_args.as_slice()
                } else {
                    args
                };
                if let Some(t) = self.override_timeout {
                    let runner = SystemSshRunner { timeout: t };
                    runner.run_ssh(pass_args, max_stdout_bytes, cancel)
                } else {
                    self.inner.run_ssh(pass_args, max_stdout_bytes, cancel)
                }
            }
        }
        let mux = MuxRunner {
            inner: self.runner.as_ref(),
            control_dir,
            override_timeout: (self.is_system && !timeout.is_zero()).then_some(timeout),
        };
        scan_remote_disk_ssh_with_runner(&target, &mux, cancel)
    }
}

/// Per-disk S.M.A.R.T. wear and thermal summary reported by a fleet node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetRemoteDiskSummary {
    /// Device path or identifier on the remote host (e.g. `/dev/nvme0n1`).
    pub device_id: String,
    /// Reported drive model string.
    #[serde(default)]
    pub model: String,
    /// Drive temperature in degrees Celsius, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_c: Option<i32>,
    /// Rated SSD wear percentage consumed (`0..=100+`), if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wear_pct: Option<u8>,
    /// Predictive health grade (`Healthy`, `Warning`, `Failing`, `Unknown`).
    #[serde(default)]
    pub grade: String,
}

/// Storage pool (ZFS / Btrfs) summary reported by a fleet node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStoragePoolSummary {
    /// Pool or filesystem mount/label name.
    pub name: String,
    /// Pool backend kind (`"zfs"` or `"btrfs"`).
    #[serde(default)]
    pub kind: String,
    /// Pool state (`"ONLINE"`, `"DEGRADED"`, `"FAULTED"`, `"OK"`).
    #[serde(default)]
    pub state: String,
    /// Used capacity percentage (`0..=100`), if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_pct: Option<u8>,
    /// Days since last scrub/balance, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_age_days: Option<u64>,
}

/// Backup restore-drill readiness summary reported by a fleet node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetBackupDrillSummary {
    /// Outcome status (`"passed"`, `"partial"`, `"failed"`, `"never"`).
    #[serde(default)]
    pub last_status: String,
    /// Measured Recovery Time Objective in milliseconds, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rto_ms: Option<u64>,
    /// Number of sample files verified via BLAKE3 in the last drill.
    #[serde(default)]
    pub blake3_matched: u64,
    /// Whether decryption credentials were verified non-interactively.
    #[serde(default)]
    pub decryption_ready: bool,
}

/// SMART and ZFS/Btrfs pool health summary reported by a fleet node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetSmartZfsSummary {
    /// Count of healthy SMART disks.
    #[serde(default)]
    pub smart_healthy_disks: u32,
    /// Count of failing/warning SMART disks.
    #[serde(default)]
    pub smart_failing_disks: u32,
    /// Count of `ONLINE` ZFS pools.
    #[serde(default)]
    pub zfs_pools_online: u32,
    /// Count of `DEGRADED`/`FAULTED` ZFS pools.
    #[serde(default)]
    pub zfs_pools_degraded: u32,
    /// Count of healthy Btrfs pools.
    #[serde(default)]
    pub btrfs_pools_online: u32,
    /// Count of degraded/unbalanced Btrfs pools.
    #[serde(default)]
    pub btrfs_pools_degraded: u32,
    /// Per-disk remote SMART wear/temp entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<FleetRemoteDiskSummary>,
    /// Per-pool ZFS/Btrfs summaries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<FleetStoragePoolSummary>,
    /// Optional human-readable summary string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_text: Option<String>,
}

/// Backup freshness & restore-drill summary reported by a fleet node.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FleetBackupFreshnessSummary {
    /// Age of most recent verified backup in hours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_age_hours: Option<f64>,
    /// `true` when backup age exceeds freshness policy threshold.
    #[serde(default)]
    pub is_stale: bool,
    /// Backup provider name (e.g. `restic`, `borg`, `timemachine`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Latest backup restore-drill readiness summary, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_drill: Option<FleetBackupDrillSummary>,
}

/// Disk-full ETA summary for a single volume on a fleet node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetDiskEtaSummary {
    /// Volume mount point.
    pub mount_point: String,
    /// Used bytes on the volume.
    #[serde(default)]
    pub used_bytes: u64,
    /// Total capacity bytes on the volume.
    #[serde(default)]
    pub total_bytes: u64,
    /// Estimated days until disk exhaustion (`None` if stable or shrinking).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<f64>,
}

/// Compact summary of a `SignedCleanupProposal` (`broomie://plan/<hash>`) collected from a fleet node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetCleanupProposalSummary {
    /// Canonical BLAKE3 proposal hash.
    pub proposal_hash: String,
    /// Canonical handoff URI (`broomie://plan/<hash>`).
    pub uri: String,
    /// Human-readable summary of the proposed cleanup.
    pub summary: String,
    /// Source tool that generated the proposal.
    #[serde(default)]
    pub source_tool: String,
    /// Signature kind (`blake3_keyed_device`, `unsigned_no_device_key`, etc.).
    #[serde(default)]
    pub signature_kind: String,
    /// Total reclaimable bytes in the proposed cleanup plan.
    #[serde(default)]
    pub total_reclaim_bytes: u64,
    /// Number of items in the proposed cleanup plan.
    #[serde(default)]
    pub item_count: usize,
    /// Proposal expiration timestamp if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Cleanup proposal summary attributed to a specific fleet host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetNodeProposal {
    /// Host identifier from [`FleetHost::id`].
    pub host_id: String,
    /// Collected cleanup proposal summary.
    pub proposal: FleetCleanupProposalSummary,
}

#[derive(Debug, Deserialize)]
struct RemoteProposalWire {
    proposal_hash: String,
    uri: String,
    summary: String,
    #[serde(default)]
    source_tool: String,
    #[serde(default)]
    signature_kind: String,
    #[serde(default)]
    total_reclaim_bytes: Option<u64>,
    #[serde(default)]
    item_count: Option<usize>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    plan: Option<RemoteProposalPlanWire>,
}

#[derive(Debug, Deserialize)]
struct RemoteProposalPlanWire {
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    items: Vec<serde_json::Value>,
}

impl From<RemoteProposalWire> for FleetCleanupProposalSummary {
    fn from(w: RemoteProposalWire) -> Self {
        let total_reclaim_bytes = w
            .total_reclaim_bytes
            .or_else(|| w.plan.as_ref().map(|p| p.total_bytes))
            .unwrap_or(0);
        let item_count = w
            .item_count
            .or_else(|| w.plan.as_ref().map(|p| p.items.len()))
            .unwrap_or(0);
        Self {
            proposal_hash: w.proposal_hash,
            uri: w.uri,
            summary: w.summary,
            source_tool: w.source_tool,
            signature_kind: w.signature_kind,
            total_reclaim_bytes,
            item_count,
            expires_at: w.expires_at,
        }
    }
}

/// Beszel-parity read-only per-container CPU & RAM summary reported by a fleet node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetContainerStat {
    /// Container name or identifier.
    pub name: String,
    /// Instantaneous CPU utilization percentage.
    pub cpu_percent: f32,
    /// Resident memory usage in bytes.
    pub mem_bytes: u64,
}

/// Beszel-parity read-only GPU utilization, VRAM, and temperature summary reported by a fleet node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetGpuStat {
    /// GPU adapter name/model.
    pub name: String,
    /// GPU core utilization percentage (`0..=100`), if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utilization_percent: Option<f32>,
    /// Used VRAM in bytes, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vram_used_bytes: Option<u64>,
    /// Total VRAM in bytes, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vram_total_bytes: Option<u64>,
    /// GPU temperature in degrees Celsius, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_celsius: Option<f32>,
}

#[derive(Debug, Deserialize)]
struct RemoteStatusWire {
    #[serde(default)]
    health_score: Option<u8>,
    #[serde(default)]
    smart_zfs: Option<FleetSmartZfsSummary>,
    #[serde(default)]
    backup_freshness: Option<FleetBackupFreshnessSummary>,
    #[serde(default)]
    disk_etas: Vec<FleetDiskEtaSummary>,
    #[serde(default)]
    top_containers: Vec<FleetContainerStat>,
    #[serde(default)]
    gpus: Vec<FleetGpuStat>,
    #[serde(default)]
    proposals: Vec<RemoteProposalWire>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RemoteProposalsEnvelope {
    Wrapped { proposals: Vec<RemoteProposalWire> },
    List(Vec<RemoteProposalWire>),
}

/// Per-node status result inside [`FleetStatusReport`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetNodeStatus {
    /// Host identifier (`FleetHost::id`).
    pub host_id: String,
    /// SSH target used to connect.
    pub ssh_target: String,
    /// Tags associated with the host.
    pub tags: Vec<String>,
    /// Whether the host responded successfully (either structured JSON or agentless fallback).
    pub reachable: bool,
    /// Transport mode used (`StructuredJson` or `AgentlessFallback`).
    pub transport_mode: FleetTransportMode,
    /// Composite system health score (`0..=100`), when reported by remote `broomie`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_score: Option<u8>,
    /// SMART & ZFS pool health summary, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_zfs: Option<FleetSmartZfsSummary>,
    /// Backup freshness summary, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_freshness: Option<FleetBackupFreshnessSummary>,
    /// Per-volume disk-full ETA summaries.
    #[serde(default)]
    pub disk_etas: Vec<FleetDiskEtaSummary>,
    /// Beszel-parity top containers by CPU/RAM on this node.
    #[serde(default)]
    pub top_containers: Vec<FleetContainerStat>,
    /// Beszel-parity GPU utilization / VRAM / thermal stats on this node.
    #[serde(default)]
    pub gpus: Vec<FleetGpuStat>,
    /// Signed cleanup proposal summaries returned by the node.
    #[serde(default)]
    pub proposals: Vec<FleetCleanupProposalSummary>,
    /// Agentless remote disk scan report populated when `transport_mode == AgentlessFallback`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_scan: Option<RemoteSshScanReport>,
    /// Error message when `reachable == false` or non-fatal diagnostic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Wall-clock duration of the node probe in milliseconds.
    pub duration_ms: u64,
}

/// Aggregated status report across all selected nodes in a [`FleetInventory`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetStatusReport {
    /// Timestamp when the report completed.
    pub generated_at: DateTime<Utc>,
    /// Total matched hosts targeted by the run.
    pub total_hosts: usize,
    /// Number of reachable hosts.
    pub reachable_hosts: usize,
    /// Number of hosts that answered with structured `broomie --json`.
    pub structured_json_hosts: usize,
    /// Number of hosts inspected via agentless `remote_ssh` fallback.
    pub agentless_fallback_hosts: usize,
    /// Number of unreachable or failed hosts.
    pub unreachable_hosts: usize,
    /// Per-node status entries in inventory order.
    pub nodes: Vec<FleetNodeStatus>,
    /// Flattened cleanup proposal summaries collected across all reachable nodes.
    pub proposals: Vec<FleetNodeProposal>,
}

/// Aggregated cleanup proposals report returned by [`run_fleet_proposals`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetProposalsReport {
    /// Timestamp when the report completed.
    pub generated_at: DateTime<Utc>,
    /// Total matched hosts targeted by the run.
    pub total_hosts: usize,
    /// Number of reachable hosts.
    pub reachable_hosts: usize,
    /// Collected cleanup proposals across all nodes.
    pub proposals: Vec<FleetNodeProposal>,
    /// Per-node diagnostic errors or fallback notes.
    pub node_errors: Vec<(String, String)>,
}

fn should_fallback_agentless(out: &FleetExecOutput) -> bool {
    if out.status_code == 127 {
        return true;
    }
    let lower = out.stderr.to_ascii_lowercase();
    lower.contains("command not found")
        || lower.contains("not found") && lower.contains("broomie")
        || lower.contains("no such file or directory") && lower.contains("broomie")
}

fn run_bounded_parallel<T, F>(
    hosts: &[FleetHost],
    max_concurrency: usize,
    cancel: &CancellationToken,
    worker_fn: F,
) -> Result<Vec<T>, AnalyzerError>
where
    T: Send,
    F: Fn(&FleetHost) -> T + Sync,
{
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    let workers = max_concurrency
        .clamp(1, MAX_FLEET_MAX_CONCURRENCY)
        .min(hosts.len());
    let next_idx = AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, T)>();
    let worker_ref = &worker_fn;
    let next_idx_ref = &next_idx;

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let tx_w = tx.clone();
            scope.spawn(move || {
                loop {
                    if cancel.is_cancelled() {
                        break;
                    }
                    let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(host) = hosts.get(idx) else {
                        break;
                    };
                    let res = worker_ref(host);
                    if tx_w.send((idx, res)).is_err() {
                        break;
                    }
                }
            });
        }
    });
    drop(tx);

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut pairs: Vec<(usize, T)> = rx.into_iter().collect();
    pairs.sort_unstable_by_key(|(idx, _)| *idx);
    Ok(pairs.into_iter().map(|(_, item)| item).collect())
}

fn probe_single_host_status(
    host: &FleetHost,
    transport: &dyn FleetTransport,
    timeout: Duration,
    cancel: &CancellationToken,
) -> FleetNodeStatus {
    let start = Instant::now();
    let exec_res = transport.exec_broomie_json(host, &["status"], timeout, cancel);
    match exec_res {
        Ok(out) if out.status_code == 0 => {
            if out.truncated {
                return FleetNodeStatus {
                    host_id: host.id.clone(),
                    ssh_target: host.ssh_target.clone(),
                    tags: host.tags.clone(),
                    reachable: false,
                    transport_mode: FleetTransportMode::StructuredJson,
                    health_score: None,
                    smart_zfs: None,
                    backup_freshness: None,
                    disk_etas: Vec::new(),
                    top_containers: Vec::new(),
                    gpus: Vec::new(),
                    proposals: Vec::new(),
                    remote_scan: None,
                    error: Some("remote broomie --json status output truncated".to_string()),
                    duration_ms: start.elapsed().as_millis() as u64,
                };
            }
            match serde_json::from_slice::<RemoteStatusWire>(&out.stdout) {
                Ok(parsed) => {
                    let proposals: Vec<FleetCleanupProposalSummary> =
                        parsed.proposals.into_iter().map(Into::into).collect();
                    FleetNodeStatus {
                        host_id: host.id.clone(),
                        ssh_target: host.ssh_target.clone(),
                        tags: host.tags.clone(),
                        reachable: true,
                        transport_mode: FleetTransportMode::StructuredJson,
                        health_score: parsed.health_score,
                        smart_zfs: parsed.smart_zfs,
                        backup_freshness: parsed.backup_freshness,
                        disk_etas: parsed.disk_etas,
                        top_containers: parsed.top_containers,
                        gpus: parsed.gpus,
                        proposals,
                        remote_scan: None,
                        error: None,
                        duration_ms: start.elapsed().as_millis() as u64,
                    }
                }
                Err(err) => FleetNodeStatus {
                    host_id: host.id.clone(),
                    ssh_target: host.ssh_target.clone(),
                    tags: host.tags.clone(),
                    reachable: false,
                    transport_mode: FleetTransportMode::StructuredJson,
                    health_score: None,
                    smart_zfs: None,
                    backup_freshness: None,
                    disk_etas: Vec::new(),
                    top_containers: Vec::new(),
                    gpus: Vec::new(),
                    proposals: Vec::new(),
                    remote_scan: None,
                    error: Some(format!("invalid structured JSON from '{}': {err}", host.id)),
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            }
        }
        Ok(out) if should_fallback_agentless(&out) => {
            let scan_path = host.effective_scan_path();
            match transport.exec_agentless_scan(host, scan_path, timeout, cancel) {
                Ok(report) => {
                    let disk_etas = vec![FleetDiskEtaSummary {
                        mount_point: report.target.remote_path.clone(),
                        used_bytes: report.tree.size_bytes,
                        total_bytes: 0,
                        days_remaining: None,
                    }];
                    FleetNodeStatus {
                        host_id: host.id.clone(),
                        ssh_target: host.ssh_target.clone(),
                        tags: host.tags.clone(),
                        reachable: true,
                        transport_mode: FleetTransportMode::AgentlessFallback,
                        health_score: None,
                        smart_zfs: None,
                        backup_freshness: None,
                        disk_etas,
                        top_containers: Vec::new(),
                        gpus: Vec::new(),
                        proposals: Vec::new(),
                        remote_scan: Some(report),
                        error: None,
                        duration_ms: start.elapsed().as_millis() as u64,
                    }
                }
                Err(err) => FleetNodeStatus {
                    host_id: host.id.clone(),
                    ssh_target: host.ssh_target.clone(),
                    tags: host.tags.clone(),
                    reachable: false,
                    transport_mode: FleetTransportMode::AgentlessFallback,
                    health_score: None,
                    smart_zfs: None,
                    backup_freshness: None,
                    disk_etas: Vec::new(),
                    top_containers: Vec::new(),
                    gpus: Vec::new(),
                    proposals: Vec::new(),
                    remote_scan: None,
                    error: Some(err.to_string()),
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            }
        }
        Ok(out) => {
            let detail = if out.stderr.trim().is_empty() {
                format!("remote broomie exited with status {}", out.status_code)
            } else {
                format!(
                    "remote broomie exited with status {}: {}",
                    out.status_code,
                    out.stderr.trim()
                )
            };
            FleetNodeStatus {
                host_id: host.id.clone(),
                ssh_target: host.ssh_target.clone(),
                tags: host.tags.clone(),
                reachable: false,
                transport_mode: FleetTransportMode::StructuredJson,
                health_score: None,
                smart_zfs: None,
                backup_freshness: None,
                disk_etas: Vec::new(),
                top_containers: Vec::new(),
                gpus: Vec::new(),
                proposals: Vec::new(),
                remote_scan: None,
                error: Some(detail),
                duration_ms: start.elapsed().as_millis() as u64,
            }
        }
        Err(err) => FleetNodeStatus {
            host_id: host.id.clone(),
            ssh_target: host.ssh_target.clone(),
            tags: host.tags.clone(),
            reachable: false,
            transport_mode: FleetTransportMode::StructuredJson,
            health_score: None,
            smart_zfs: None,
            backup_freshness: None,
            disk_etas: Vec::new(),
            top_containers: Vec::new(),
            gpus: Vec::new(),
            proposals: Vec::new(),
            remote_scan: None,
            error: Some(err.to_string()),
            duration_ms: start.elapsed().as_millis() as u64,
        },
    }
}

/// Runs bounded-parallel zero-port SSH-stdio status queries across filtered hosts in `inventory`.
///
/// Automatically falls back to agentless `remote_ssh` inspection when remote hosts return exit 127.
pub fn run_fleet_status(
    inventory: &FleetInventory,
    transport: &dyn FleetTransport,
    host_filter: Option<&str>,
    tag_filter: Option<&str>,
    cancel: &CancellationToken,
) -> Result<FleetStatusReport, AnalyzerError> {
    inventory.validate()?;
    let selected = inventory.filter(host_filter, tag_filter)?;
    let timeout = Duration::from_secs(inventory.timeout_secs);

    let nodes = run_bounded_parallel(&selected, inventory.max_concurrency, cancel, |host| {
        probe_single_host_status(host, transport, timeout, cancel)
    })?;

    let mut reachable_hosts = 0usize;
    let mut structured_json_hosts = 0usize;
    let mut agentless_fallback_hosts = 0usize;
    let mut unreachable_hosts = 0usize;
    let mut proposals = Vec::new();

    for node in &nodes {
        if node.reachable {
            reachable_hosts += 1;
            match node.transport_mode {
                FleetTransportMode::StructuredJson => structured_json_hosts += 1,
                FleetTransportMode::AgentlessFallback => agentless_fallback_hosts += 1,
            }
            for prop in &node.proposals {
                proposals.push(FleetNodeProposal {
                    host_id: node.host_id.clone(),
                    proposal: prop.clone(),
                });
            }
        } else {
            unreachable_hosts += 1;
        }
    }

    Ok(FleetStatusReport {
        generated_at: Utc::now(),
        total_hosts: nodes.len(),
        reachable_hosts,
        structured_json_hosts,
        agentless_fallback_hosts,
        unreachable_hosts,
        nodes,
        proposals,
    })
}

/// Runs bounded-parallel zero-port SSH-stdio proposal collection (`broomie --json proposals`)
/// across filtered hosts in `inventory`.
pub fn run_fleet_proposals(
    inventory: &FleetInventory,
    transport: &dyn FleetTransport,
    host_filter: Option<&str>,
    tag_filter: Option<&str>,
    cancel: &CancellationToken,
) -> Result<FleetProposalsReport, AnalyzerError> {
    inventory.validate()?;
    let selected = inventory.filter(host_filter, tag_filter)?;
    let timeout = Duration::from_secs(inventory.timeout_secs);

    enum ProposalOutcome {
        Ok {
            host_id: String,
            proposals: Vec<FleetCleanupProposalSummary>,
        },
        AgentlessNote {
            host_id: String,
            note: String,
        },
        Err {
            host_id: String,
            error: String,
        },
    }

    let outcomes = run_bounded_parallel(&selected, inventory.max_concurrency, cancel, |host| {
        match transport.exec_broomie_json(host, &["proposals"], timeout, cancel) {
            Ok(out) if out.status_code == 0 => {
                if out.truncated {
                    return ProposalOutcome::Err {
                        host_id: host.id.clone(),
                        error: "remote proposals output truncated".to_string(),
                    };
                }
                match serde_json::from_slice::<RemoteProposalsEnvelope>(&out.stdout) {
                    Ok(RemoteProposalsEnvelope::Wrapped { proposals })
                    | Ok(RemoteProposalsEnvelope::List(proposals)) => ProposalOutcome::Ok {
                        host_id: host.id.clone(),
                        proposals: proposals.into_iter().map(Into::into).collect(),
                    },
                    Err(err) => ProposalOutcome::Err {
                        host_id: host.id.clone(),
                        error: format!("invalid proposals JSON: {err}"),
                    },
                }
            }
            Ok(out) if should_fallback_agentless(&out) => ProposalOutcome::AgentlessNote {
                host_id: host.id.clone(),
                note: "broomie not installed on remote host; signed proposals unavailable in agentless mode"
                    .to_string(),
            },
            Ok(out) => ProposalOutcome::Err {
                host_id: host.id.clone(),
                error: format!(
                    "remote proposals command failed (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                ),
            },
            Err(err) => ProposalOutcome::Err {
                host_id: host.id.clone(),
                error: err.to_string(),
            },
        }
    })?;

    let mut reachable_hosts = 0usize;
    let mut proposals = Vec::new();
    let mut node_errors = Vec::new();

    for outcome in outcomes {
        match outcome {
            ProposalOutcome::Ok {
                host_id,
                proposals: list,
            } => {
                reachable_hosts += 1;
                for proposal in list {
                    proposals.push(FleetNodeProposal {
                        host_id: host_id.clone(),
                        proposal,
                    });
                }
            }
            ProposalOutcome::AgentlessNote { host_id, note } => {
                reachable_hosts += 1;
                node_errors.push((host_id, note));
            }
            ProposalOutcome::Err { host_id, error } => {
                node_errors.push((host_id, error));
            }
        }
    }

    Ok(FleetProposalsReport {
        generated_at: Utc::now(),
        total_hosts: selected.len(),
        reachable_hosts,
        proposals,
        node_errors,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn fleet_toml_schema_parses_serializes_and_filters_by_host_and_tag() {
        let toml_src = r#"
max_concurrency = 4
timeout_secs = 20

[[hosts]]
id = "nas01"
ssh_target = "nas01.home.arpa"
user = "admin"
port = 2222
proxy_jump = "bastion.home.arpa:2200"
identity_file = "~/.ssh/id_ed25519"
tags = ["homelab", "zfs", "storage"]
remote_broomie_bin = "/usr/local/bin/broomie"

[[hosts]]
id = "k8s-worker-1"
ssh_target = "100.64.0.15"
tags = ["homelab", "k8s"]
scan_path = "/var/lib"
"#;

        let inv = FleetInventory::parse_toml(toml_src).expect("parse fleet.toml");
        assert_eq!(inv.max_concurrency, 4);
        assert_eq!(inv.timeout_secs, 20);
        assert_eq!(inv.hosts.len(), 2);
        assert_eq!(inv.hosts[0].ssh_destination(), "admin@nas01.home.arpa");
        assert_eq!(
            inv.hosts[0].effective_remote_bin(),
            "/usr/local/bin/broomie"
        );
        assert_eq!(inv.hosts[1].effective_scan_path(), "/var/lib");

        let roundtrip =
            FleetInventory::parse_toml(&inv.to_toml_string().expect("serialize")).expect("reparse");
        assert_eq!(roundtrip, inv);

        let zfs_hosts = inv.filter(None, Some("ZFS")).expect("filter tag");
        assert_eq!(zfs_hosts.len(), 1);
        assert_eq!(zfs_hosts[0].id, "nas01");

        let single = inv
            .filter(Some("k8s-worker-1"), Some("homelab"))
            .expect("filter host+tag");
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].ssh_target, "100.64.0.15");

        // Duplicate host id must fail validation
        let dup_toml = r#"
[[hosts]]
id = "dup"
ssh_target = "a.local"
[[hosts]]
id = "dup"
ssh_target = "b.local"
"#;
        assert!(FleetInventory::parse_toml(dup_toml).is_err());
    }

    #[test]
    fn ssh_config_importer_extracts_directives_and_skips_wildcards() {
        let cfg = r#"
# Global wildcard defaults must be skipped
Host *
    User nobody
    ServerAliveInterval 60

Host *.internal prod-?
    User wildcard

Host nas nas-alias
    HostName 192.168.10.20
    User storage
    Port 2202
    ProxyJump jump@bastion.example.com:2222
    IdentityFile ~/.ssh/nas_key

Match host *.prod exec "true"
    User matchuser

Host pve01
    HostName=pve01.tailnet.ts.net
    User=root
"#;
        let hosts = parse_ssh_config(cfg).expect("parse ssh config");
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0].id, "nas");
        assert_eq!(hosts[0].ssh_target, "192.168.10.20");
        assert_eq!(hosts[0].user.as_deref(), Some("storage"));
        assert_eq!(hosts[0].port, Some(2202));
        assert_eq!(
            hosts[0].proxy_jump.as_deref(),
            Some("jump@bastion.example.com:2222")
        );
        assert_eq!(hosts[0].identity_file.as_deref(), Some("~/.ssh/nas_key"));
        assert_eq!(hosts[1].id, "nas-alias");
        assert_eq!(hosts[2].id, "pve01");
        assert_eq!(hosts[2].ssh_target, "pve01.tailnet.ts.net");
        assert_eq!(hosts[2].user.as_deref(), Some("root"));
    }

    #[test]
    fn tailscale_status_json_importer_selects_online_peers_and_tags() {
        let json = r#"{
  "Peer": {
    "nodekey:1": {
      "HostName": "media-box",
      "DNSName": "media-box.tail123.ts.net.",
      "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::10"],
      "OS": "Linux",
      "Online": true,
      "Tags": ["tag:homelab", "tag:media"]
    },
    "nodekey:2": {
      "HostName": "offline-laptop",
      "DNSName": "offline.tail123.ts.net.",
      "TailscaleIPs": ["100.64.0.11"],
      "OS": "macOS",
      "Online": false,
      "Tags": ["tag:workstation"]
    },
    "nodekey:3": {
      "HostName": "backup-pi",
      "DNSName": "",
      "TailscaleIPs": ["100.64.0.12"],
      "OS": "linux",
      "Online": true,
      "Tags": []
    }
  }
}"#;
        let hosts = import_tailscale_status_json(json).expect("import tailscale");
        assert_eq!(hosts.len(), 2);

        let media = hosts
            .iter()
            .find(|h| h.id == "media-box")
            .expect("media-box");
        assert_eq!(media.ssh_target, "media-box.tail123.ts.net");
        assert!(media.has_tag("tailscale"));
        assert!(media.has_tag("linux"));
        assert!(media.has_tag("homelab"));
        assert!(media.has_tag("media"));

        let pi = hosts
            .iter()
            .find(|h| h.id == "backup-pi")
            .expect("backup-pi");
        assert_eq!(pi.ssh_target, "100.64.0.12");
        assert!(hosts.iter().all(|h| h.id != "offline-laptop"));
    }

    #[test]
    fn ssh_stdio_transport_rejects_option_and_shell_injection() {
        let bad_hosts = [
            FleetHost {
                id: "-oProxyCommand=id".to_string(),
                ssh_target: "nas.local".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                identity_file: None,
                tags: Vec::new(),
                remote_broomie_bin: None,
                scan_path: None,
            },
            FleetHost {
                id: "nas".to_string(),
                ssh_target: "-oPermitLocalCommand=yes".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                identity_file: None,
                tags: Vec::new(),
                remote_broomie_bin: None,
                scan_path: None,
            },
            FleetHost {
                id: "nas".to_string(),
                ssh_target: "nas.local;rm -rf /".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                identity_file: None,
                tags: Vec::new(),
                remote_broomie_bin: None,
                scan_path: None,
            },
            FleetHost {
                id: "nas".to_string(),
                ssh_target: "nas.local".to_string(),
                user: Some("-evil".to_string()),
                port: None,
                proxy_jump: None,
                identity_file: None,
                tags: Vec::new(),
                remote_broomie_bin: None,
                scan_path: None,
            },
            FleetHost {
                id: "nas".to_string(),
                ssh_target: "nas.local".to_string(),
                user: None,
                port: None,
                proxy_jump: Some("bastion$(id)".to_string()),
                identity_file: None,
                tags: Vec::new(),
                remote_broomie_bin: None,
                scan_path: None,
            },
            FleetHost {
                id: "nas".to_string(),
                ssh_target: "nas.local".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                identity_file: Some("-oIdentityAgent=evil".to_string()),
                tags: Vec::new(),
                remote_broomie_bin: None,
                scan_path: None,
            },
            FleetHost {
                id: "nas".to_string(),
                ssh_target: "nas.local".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                identity_file: None,
                tags: Vec::new(),
                remote_broomie_bin: Some("broomie;id".to_string()),
                scan_path: None,
            },
        ];

        for bad in &bad_hosts {
            assert!(
                SshStdioFleetTransport::build_ssh_broomie_args(bad, &["status"]).is_err(),
                "expected injection rejection for {bad:?}"
            );
        }

        let valid = FleetHost {
            id: "nas".to_string(),
            ssh_target: "nas.local".to_string(),
            user: Some("ops".to_string()),
            port: Some(2222),
            proxy_jump: Some("jump.local".to_string()),
            identity_file: Some("~/.ssh/id_ed25519".to_string()),
            tags: vec!["zfs".to_string()],
            remote_broomie_bin: None,
            scan_path: None,
        };
        assert!(SshStdioFleetTransport::build_ssh_broomie_args(&valid, &["status;id"]).is_err());
        let argv = SshStdioFleetTransport::build_ssh_broomie_args(&valid, &["status"])
            .expect("valid argv");
        assert!(argv.windows(2).any(|w| w == ["-o", "BatchMode=yes"]));
        assert!(argv.windows(2).any(|w| w == ["-o", "ConnectTimeout=10"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["-o", "ClearAllForwardings=yes"])
        );
        assert!(!argv.iter().any(|a| a.contains("StrictHostKeyChecking=no")));
        assert!(
            argv.ends_with(&[
                "--".to_string(),
                "ops@nas.local".to_string(),
                "broomie".to_string(),
                "--json".to_string(),
                "status".to_string(),
            ]),
            "unexpected argv: {argv:?}"
        );
    }

    struct MockSshRunner {
        captured_argvs: Mutex<Vec<Vec<String>>>,
        responses: HashMap<String, SshCommandOutput>,
    }

    impl SshCommandRunner for MockSshRunner {
        fn run_ssh(
            &self,
            args: &[String],
            _max_stdout_bytes: usize,
            _cancel: &CancellationToken,
        ) -> Result<SshCommandOutput, AnalyzerError> {
            self.captured_argvs
                .lock()
                .expect("lock")
                .push(args.to_vec());
            let joined = args.join(" ");
            for (needle, resp) in &self.responses {
                if joined.contains(needle) {
                    return Ok(resp.clone());
                }
            }
            Err(AnalyzerError::CommandFailed {
                program: "ssh".to_string(),
                reason: format!("no mock response for {joined}"),
            })
        }
    }

    #[test]
    fn fleet_status_and_proposals_handle_structured_json_and_agentless_fallback_with_bounded_concurrency()
     {
        // 1. Test SshStdioFleetTransport directly: host1 returns structured JSON, host2 returns 127 -> agentless fallback!
        let mut responses = HashMap::new();
        responses.insert(
            "host1.local broomie --json status".to_string(),
            SshCommandOutput {
                status_code: 0,
                stdout: br#"{
  "health_score": 94,
  "smart_zfs": {
    "smart_healthy_disks": 4,
    "smart_failing_disks": 0,
    "zfs_pools_online": 2,
    "zfs_pools_degraded": 0,
    "summary_text": "2 ZFS pools ONLINE, 4 NVMe healthy"
  },
  "backup_freshness": {
    "last_backup_age_hours": 3.5,
    "is_stale": false,
    "provider": "restic"
  },
  "disk_etas": [
    {
      "mount_point": "/tank",
      "used_bytes": 1000000,
      "total_bytes": 4000000,
      "days_remaining": 142.5
    }
  ],
  "proposals": [
    {
      "proposal_hash": "abc123",
      "uri": "broomie://plan/abc123",
      "summary": "Prune old cargo targets",
      "source_tool": "broomie_propose_cleanup_plan",
      "signature_kind": "blake3_keyed_device",
      "plan": {
        "total_bytes": 1073741824,
        "items": [{ "path": "/var/tmp/old" }, { "path": "/var/cache/pkg" }]
      }
    }
  ]
}"#
                .to_vec(),
                stderr: String::new(),
                truncated: false,
            },
        );
        responses.insert(
            "host2.local broomie --json status".to_string(),
            SshCommandOutput {
                status_code: 127,
                stdout: Vec::new(),
                stderr: "bash: line 1: broomie: command not found\n".to_string(),
                truncated: false,
            },
        );
        responses.insert(
            "host2.local if LC_ALL=C find".to_string(),
            SshCommandOutput {
                status_code: 0,
                stdout: b"d\t0\t0\t1700000000\t/var\nf\t4096\t8\t1700000000\t/var/app.log\n"
                    .to_vec(),
                stderr: String::new(),
                truncated: false,
            },
        );

        let runner = Arc::new(MockSshRunner {
            captured_argvs: Mutex::new(Vec::new()),
            responses,
        });
        let transport = SshStdioFleetTransport::with_runner(runner.clone());
        let inv = FleetInventory {
            hosts: vec![
                FleetHost {
                    id: "host1".to_string(),
                    ssh_target: "host1.local".to_string(),
                    user: None,
                    port: None,
                    proxy_jump: None,
                    identity_file: None,
                    tags: vec!["homelab".to_string()],
                    remote_broomie_bin: None,
                    scan_path: None,
                },
                FleetHost {
                    id: "host2".to_string(),
                    ssh_target: "host2.local".to_string(),
                    user: None,
                    port: None,
                    proxy_jump: None,
                    identity_file: None,
                    tags: vec!["homelab".to_string()],
                    remote_broomie_bin: None,
                    scan_path: Some("/var".to_string()),
                },
                FleetHost {
                    id: "host3".to_string(),
                    ssh_target: "host3.local".to_string(),
                    user: None,
                    port: None,
                    proxy_jump: None,
                    identity_file: None,
                    tags: vec!["homelab".to_string()],
                    remote_broomie_bin: None,
                    scan_path: None,
                },
            ],
            max_concurrency: 2,
            timeout_secs: 10,
        };

        let cancel = CancellationToken::new();
        let report = run_fleet_status(&inv, &transport, None, Some("homelab"), &cancel)
            .expect("fleet status");
        assert_eq!(report.total_hosts, 3);
        assert_eq!(report.reachable_hosts, 2);
        assert_eq!(report.structured_json_hosts, 1);
        assert_eq!(report.agentless_fallback_hosts, 1);
        assert_eq!(report.unreachable_hosts, 1);

        assert_eq!(
            report.nodes[0].transport_mode,
            FleetTransportMode::StructuredJson
        );
        assert_eq!(report.nodes[0].health_score, Some(94));
        assert_eq!(report.nodes[0].proposals.len(), 1);
        assert_eq!(
            report.nodes[0].proposals[0].total_reclaim_bytes,
            1_073_741_824
        );
        assert_eq!(report.nodes[0].proposals[0].item_count, 2);
        assert_eq!(report.proposals.len(), 1);
        assert_eq!(report.proposals[0].host_id, "host1");

        assert_eq!(
            report.nodes[1].transport_mode,
            FleetTransportMode::AgentlessFallback
        );
        assert!(report.nodes[1].reachable);
        let scan = report.nodes[1]
            .remote_scan
            .as_ref()
            .expect("agentless remote scan");
        assert_eq!(scan.tree.size_bytes, 4096);
        assert!(!report.nodes[2].reachable);

        // 2. Bounded concurrency + run_fleet_proposals test using a sleeping mock FleetTransport
        struct ConcurrencyProbeTransport {
            in_flight: AtomicUsize,
            max_seen: AtomicUsize,
        }

        impl FleetTransport for ConcurrencyProbeTransport {
            fn exec_broomie_json(
                &self,
                host: &FleetHost,
                _subcommand_args: &[&str],
                _timeout: Duration,
                _cancel: &CancellationToken,
            ) -> Result<FleetExecOutput, AnalyzerError> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_seen.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(25));
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                let payload = format!(
                    r#"{{"proposals":[{{"proposal_hash":"h-{}","uri":"broomie://plan/h-{}","summary":"Clean {}","total_reclaim_bytes":2048,"item_count":1}}]}}"#,
                    host.id, host.id, host.id
                );
                Ok(FleetExecOutput {
                    status_code: 0,
                    stdout: payload.into_bytes(),
                    stderr: String::new(),
                    truncated: false,
                })
            }

            fn exec_agentless_scan(
                &self,
                _host: &FleetHost,
                _remote_path: &str,
                _timeout: Duration,
                _cancel: &CancellationToken,
            ) -> Result<RemoteSshScanReport, AnalyzerError> {
                unreachable!("not used in proposals test")
            }
        }

        let probe_transport = ConcurrencyProbeTransport {
            in_flight: AtomicUsize::new(0),
            max_seen: AtomicUsize::new(0),
        };
        let bounded_inv = FleetInventory {
            hosts: (0..6)
                .map(|i| FleetHost {
                    id: format!("node-{i}"),
                    ssh_target: format!("node-{i}.local"),
                    user: None,
                    port: None,
                    proxy_jump: None,
                    identity_file: None,
                    tags: vec!["batch".to_string()],
                    remote_broomie_bin: None,
                    scan_path: None,
                })
                .collect(),
            max_concurrency: 2,
            timeout_secs: 10,
        };
        let prop_report =
            run_fleet_proposals(&bounded_inv, &probe_transport, None, Some("batch"), &cancel)
                .expect("run_fleet_proposals");
        assert_eq!(prop_report.total_hosts, 6);
        assert_eq!(prop_report.reachable_hosts, 6);
        assert_eq!(prop_report.proposals.len(), 6);
        assert!(
            probe_transport.max_seen.load(Ordering::SeqCst) <= 2,
            "concurrency exceeded bound: {}",
            probe_transport.max_seen.load(Ordering::SeqCst)
        );
    }
}
