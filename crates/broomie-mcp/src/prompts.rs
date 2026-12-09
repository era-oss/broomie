use serde_json::{Map, Value};

use crate::error::McpError;
use crate::protocol::{
    GetPromptResult, PromptArgument, PromptDefinition, PromptMessage, PromptMessageContent,
};

pub const PROMPT_TRIAGE_DISK_BLOAT: &str = "triage-disk-bloat";
pub const PROMPT_AUDIT_AGENT_SECURITY: &str = "audit-agent-security";
pub const PROMPT_PREPARE_SAFE_CLEANUP: &str = "prepare-safe-cleanup";
pub const PROMPT_VERIFY_BACKUP_READINESS: &str = "verify-backup-readiness";

/// Returns the 4 structured read-only diagnostic prompt workflows for `prompts/list`.
pub fn list_prompts() -> Vec<PromptDefinition> {
    vec![
        PromptDefinition {
            name: PROMPT_TRIAGE_DISK_BLOAT.to_string(),
            title: Some("Triage Disk Bloat".to_string()),
            description: "Structured read-only workflow to locate large directories, hidden disk space, duplicate files, and agent/dev cache bloat.".to_string(),
            arguments: vec![
                PromptArgument {
                    name: "root".to_string(),
                    description: "Optional target directory path to inspect (defaults to user home).".to_string(),
                    required: false,
                },
                PromptArgument {
                    name: "min_size_mb".to_string(),
                    description: "Optional minimum file size threshold in MiB (defaults to 100).".to_string(),
                    required: false,
                },
            ],
        },
        PromptDefinition {
            name: PROMPT_AUDIT_AGENT_SECURITY.to_string(),
            title: Some("Audit AI Agent & MCP Security".to_string()),
            description: "Structured offline security audit workflow covering MCP pinning drift, MCP runtime firewall alerts, secret hygiene, persistence entries, and OS permissions.".to_string(),
            arguments: vec![
                PromptArgument {
                    name: "project_roots".to_string(),
                    description: "Optional comma-separated project root directories to inspect for project-scoped MCP configs.".to_string(),
                    required: false,
                },
                PromptArgument {
                    name: "max_files".to_string(),
                    description: "Optional max files for offline secret-hygiene scanning (1..=2000, default 200).".to_string(),
                    required: false,
                },
            ],
        },
        PromptDefinition {
            name: PROMPT_PREPARE_SAFE_CLEANUP.to_string(),
            title: Some("Prepare Safe Human-Approved Cleanup".to_string()),
            description: "Read-only workflow to scan reclaimable junk, check file locks and backup readiness, and generate an unpersisted SignedCleanupProposal for human CLI verification.".to_string(),
            arguments: vec![
                PromptArgument {
                    name: "profile".to_string(),
                    description: "Scan profile ('quick', 'dev', 'deep', or 'privacy'; defaults to 'quick').".to_string(),
                    required: false,
                },
                PromptArgument {
                    name: "deletion_mode".to_string(),
                    description: "Safe deletion mode ('trash' or 'dry_run'; defaults to 'trash').".to_string(),
                    required: false,
                },
            ],
        },
        PromptDefinition {
            name: PROMPT_VERIFY_BACKUP_READINESS.to_string(),
            title: Some("Verify Backup & Recovery Readiness".to_string()),
            description: "Read-only diagnostic workflow auditing backup provider freshness, CoW/shadow snapshots, SMART drive health stories, and recovery vault status before maintenance.".to_string(),
            arguments: vec![PromptArgument {
                name: "device_id".to_string(),
                description: "Optional block device identifier to focus S.M.A.R.T. health narrative analysis.".to_string(),
                required: false,
            }],
        },
    ]
}

/// Renders a diagnostic prompt workflow for `prompts/get` with strict argument validation.
pub fn get_prompt(name: &str, arguments: Map<String, Value>) -> Result<GetPromptResult, McpError> {
    let string_args = parse_string_args(name, arguments)?;

    match name {
        PROMPT_TRIAGE_DISK_BLOAT => build_triage_disk_bloat(string_args),
        PROMPT_AUDIT_AGENT_SECURITY => build_audit_agent_security(string_args),
        PROMPT_PREPARE_SAFE_CLEANUP => build_prepare_safe_cleanup(string_args),
        PROMPT_VERIFY_BACKUP_READINESS => build_verify_backup_readiness(string_args),
        other => Err(McpError::InvalidParams(format!(
            "Unknown prompt '{other}'; expected one of: {PROMPT_TRIAGE_DISK_BLOAT}, {PROMPT_AUDIT_AGENT_SECURITY}, {PROMPT_PREPARE_SAFE_CLEANUP}, {PROMPT_VERIFY_BACKUP_READINESS}"
        ))),
    }
}

fn parse_string_args(
    prompt_name: &str,
    arguments: Map<String, Value>,
) -> Result<Map<String, Value>, McpError> {
    let mut out = Map::new();
    for (k, v) in arguments {
        let Some(s) = v.as_str() else {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for prompt '{prompt_name}': argument '{k}' must be a string"
            )));
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for prompt '{prompt_name}': argument '{k}' must not be empty"
            )));
        }
        out.insert(k, Value::String(trimmed.to_string()));
    }
    Ok(out)
}

fn reject_unknown_prompt_args(
    prompt_name: &str,
    args: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), McpError> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for prompt '{prompt_name}': unknown argument '{key}'"
            )));
        }
    }
    Ok(())
}

fn str_arg<'a>(args: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn build_triage_disk_bloat(args: Map<String, Value>) -> Result<GetPromptResult, McpError> {
    reject_unknown_prompt_args(PROMPT_TRIAGE_DISK_BLOAT, &args, &["root", "min_size_mb"])?;
    let root = str_arg(&args, "root").unwrap_or("~");
    let min_size_mb = match str_arg(&args, "min_size_mb") {
        Some(raw) => {
            let parsed: u64 = raw.parse().map_err(|_| {
                McpError::InvalidParams(format!(
                    "Invalid 'min_size_mb' for prompt '{PROMPT_TRIAGE_DISK_BLOAT}': expected positive integer"
                ))
            })?;
            if parsed == 0 {
                return Err(McpError::InvalidParams(format!(
                    "Invalid 'min_size_mb' for prompt '{PROMPT_TRIAGE_DISK_BLOAT}': must be >= 1"
                )));
            }
            parsed
        }
        None => 100,
    };

    let text = format!(
        "Run a strictly read-only disk bloat triage for root `{root}` (min file size `{min_size_mb}` MiB):\n\
         1. Read `broomie://health` to establish baseline volume usage, hidden-space insights, and backup readiness.\n\
         2. Call `broomie_volume_space_breakdown` (path: `{root}`) to reconcile apparent vs. purgeable/snapshot/cloud bytes.\n\
         3. Call `broomie_scan_disk_tree` (path: `{root}`, max_depth: 4) with `_meta.progressToken` to identify top space-consuming subtrees.\n\
         4. Call `find_large_files` (path: `{root}`, min_size_mb: {min_size_mb}, top: 50) and `broomie_find_exact_duplicates` (path: `{root}`) to find large stale files and exact duplicate clusters.\n\
         5. Inspect developer/AI bloat via `broomie_dev_infra_summary`, `broomie_scan_agent_storage`, `broomie_list_ai_models`, and `broomie_list_git_worktrees`.\n\
         6. Summarize findings by reclaimable bytes and safety risk before proposing any cleanup."
    );

    Ok(GetPromptResult {
        description: "Read-only disk bloat triage workflow".to_string(),
        messages: vec![PromptMessage {
            role: "user".to_string(),
            content: PromptMessageContent {
                kind: "text".to_string(),
                text,
            },
        }],
    })
}

fn build_audit_agent_security(args: Map<String, Value>) -> Result<GetPromptResult, McpError> {
    reject_unknown_prompt_args(
        PROMPT_AUDIT_AGENT_SECURITY,
        &args,
        &["project_roots", "max_files"],
    )?;
    let project_roots = str_arg(&args, "project_roots").unwrap_or("(default user configs)");
    let max_files = match str_arg(&args, "max_files") {
        Some(raw) => {
            let parsed: usize = raw.parse().map_err(|_| {
                McpError::InvalidParams(format!(
                    "Invalid 'max_files' for prompt '{PROMPT_AUDIT_AGENT_SECURITY}': expected integer 1..=2000"
                ))
            })?;
            if !(1..=2000).contains(&parsed) {
                return Err(McpError::InvalidParams(format!(
                    "Invalid 'max_files' for prompt '{PROMPT_AUDIT_AGENT_SECURITY}': must be 1..=2000"
                )));
            }
            parsed
        }
        None => 200,
    };

    let text = format!(
        "Run an offline, read-only security audit across AI agents, MCP servers, secrets, and host persistence (project_roots: `{project_roots}`, max_files: `{max_files}`):\n\
         1. Read `broomie://config` to verify redacted configuration and confirm security/firewall policies.\n\
         2. Call `broomie_mcp_security_audit` (with project_roots if provided) to check BLAKE3 pinning drift, steganography/prompt-injection indicators, and toxic capability combinations.\n\
         3. Call `broomie_mcp_firewall` and `broomie_list_agents` to inspect live MCP subtrees and coding-agent anomalies.\n\
         4. Call `broomie_audit_secret_hygiene` (max_files: {max_files}) to check for redacted credential exposures and weak SSH permissions.\n\
         5. Call `broomie_audit_persistence`, `broomie_audit_permissions`, and `broomie_verify_audit_chain` to verify startup persistence trust and ledger integrity.\n\
         6. Present prioritized findings with remediation steps; never print raw credentials."
    );

    Ok(GetPromptResult {
        description: "Offline AI agent and host security audit workflow".to_string(),
        messages: vec![PromptMessage {
            role: "user".to_string(),
            content: PromptMessageContent {
                kind: "text".to_string(),
                text,
            },
        }],
    })
}

fn build_prepare_safe_cleanup(args: Map<String, Value>) -> Result<GetPromptResult, McpError> {
    reject_unknown_prompt_args(
        PROMPT_PREPARE_SAFE_CLEANUP,
        &args,
        &["profile", "deletion_mode"],
    )?;
    let profile = match str_arg(&args, "profile") {
        None => "quick",
        Some(p @ ("quick" | "dev" | "deep" | "privacy")) => p,
        Some(other) => {
            return Err(McpError::InvalidParams(format!(
                "Invalid 'profile' for prompt '{PROMPT_PREPARE_SAFE_CLEANUP}': '{other}'; expected 'quick', 'dev', 'deep', or 'privacy'"
            )));
        }
    };
    let deletion_mode = match str_arg(&args, "deletion_mode") {
        None => "trash",
        Some(m @ ("trash" | "dry_run")) => m,
        Some(other) => {
            return Err(McpError::InvalidParams(format!(
                "Invalid 'deletion_mode' for prompt '{PROMPT_PREPARE_SAFE_CLEANUP}': '{other}'; only 'trash' and 'dry_run' are allowed"
            )));
        }
    };

    let text = format!(
        "Prepare a strictly read-only, human-approved cleanup proposal (profile: `{profile}`, deletion_mode: `{deletion_mode}`):\n\
         1. Read `broomie://backups/status` and `broomie://snapshots` to verify recent backups/snapshots exist before recommending cleanup.\n\
         2. Call `broomie_smart_care_context` to check battery, quiet hours, and active coding-agent constraints.\n\
         3. Call `broomie_scan_junk` (profile: `{profile}`) with `_meta.progressToken` to inspect candidate items.\n\
         4. Call `broomie_file_locks` on any active cache/build paths that might be held open by running processes.\n\
         5. Call `broomie_propose_cleanup_plan` (profile: `{profile}`, deletion_mode: `{deletion_mode}`) to obtain an unpersisted `SignedCleanupProposal` JSON.\n\
         6. Instruct the user to save the proposal JSON verbatim and verify/apply it via CLI (`broomie plan verify <proposal.json>` then `broomie plan apply <proposal.json>`)."
    );

    Ok(GetPromptResult {
        description: "Safe human-in-the-loop cleanup preparation workflow".to_string(),
        messages: vec![PromptMessage {
            role: "user".to_string(),
            content: PromptMessageContent {
                kind: "text".to_string(),
                text,
            },
        }],
    })
}

fn build_verify_backup_readiness(args: Map<String, Value>) -> Result<GetPromptResult, McpError> {
    reject_unknown_prompt_args(PROMPT_VERIFY_BACKUP_READINESS, &args, &["device_id"])?;
    let device_note = match str_arg(&args, "device_id") {
        Some(dev) => format!(" (focusing S.M.A.R.T. analysis on device `{dev}`)"),
        None => String::new(),
    };

    let text = format!(
        "Verify backup, snapshot, and storage hardware readiness{device_note}:\n\
         1. Read `broomie://backups/status` and call `broomie_backup_health` to inspect backup provider freshness, stale locks, and readiness score.\n\
         2. Read `broomie://snapshots` and call `broomie_list_snapshots` and `broomie_list_vault_entries` to check CoW/shadow snapshot and recovery vault coverage.\n\
         3. Call `broomie_smart_story` (read-only, zero benchmarking) and `broomie_system_health` to inspect drive wear, S.M.A.R.T. health narratives, and failure alerts.\n\
         4. Report overall readiness score, any stale backup warnings, and recommended actions before performing disk maintenance."
    );

    Ok(GetPromptResult {
        description: "Backup and storage recovery readiness verification workflow".to_string(),
        messages: vec![PromptMessage {
            role: "user".to_string(),
            content: PromptMessageContent {
                kind: "text".to_string(),
                text,
            },
        }],
    })
}
