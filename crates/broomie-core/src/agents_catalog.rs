//! Single-source-of-truth Supported Coding Agents catalog.
//!
//! Derives harness entries directly from [`broomie_monitor::AgentSignatures::default()`]
//! (`rules/agents/signatures.toml`), augments them with accurate Broomie capabilities across
//! live process monitoring, cache/storage cleanup, and MCP/config/hook inspection, and
//! cross-references live scan telemetry to surface per-agent status (`Running`, `Detected`,
//! or `Supported`).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use broomie_analyzer::SecretHygieneReport;
use broomie_cleaners::{AgentStorageReport, CleanItem};
use broomie_monitor::{AgentNode, AgentSignatures, AgentTreeSnapshot};
use serde::{Deserialize, Serialize};

/// Category of a coding agent or AI development host supported by Broomie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SupportedAgentCategory {
    /// Terminal / CLI coding agent.
    CliAgent,
    /// Standalone AI IDE or desktop coding app.
    AiIde,
    /// Editor extension / plugin agent.
    IdeExtension,
    /// Multi-agent orchestrator or persistent agent gateway daemon.
    Orchestrator,
}

impl SupportedAgentCategory {
    /// Localization key for this category label.
    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::CliAgent => "agents.category.cli",
            Self::AiIde => "agents.category.ai_ide",
            Self::IdeExtension => "agents.category.ide_ext",
            Self::Orchestrator => "agents.category.orchestrator",
        }
    }
}

/// Capability supported by Broomie for a given coding agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SupportedAgentCapability {
    /// Live process tree, CPU/RAM, zombie/orphan/runaway detection, and safe reaping.
    ProcessMonitor,
    /// Agent cache, SQLite `VACUUM`, shadow-Git checkpoints, or orphan workspace cleanup.
    StorageCleanup,
    /// MCP server, credential/permission hygiene, or workspace hook auditing.
    ConfigMcpInspection,
}

impl SupportedAgentCapability {
    /// Localization key for this capability chip label.
    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::ProcessMonitor => "agents.cap.process_monitor",
            Self::StorageCleanup => "agents.cap.storage_cleanup",
            Self::ConfigMcpInspection => "agents.cap.config_mcp",
        }
    }
}

/// Live machine status for a cataloged coding agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SupportedAgentLiveStatus {
    /// At least one live process for this agent was found in the latest `ScanAgents` snapshot.
    Running,
    /// Storage, cache, or config artifacts for this agent were found on disk.
    Detected,
    /// Supported by Broomie, with no running processes or scanned artifacts currently observed.
    Supported,
}

impl SupportedAgentLiveStatus {
    /// Localization key for this status pill label.
    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Running => "agents.status.running",
            Self::Detected => "agents.status.detected",
            Self::Supported => "agents.status.supported",
        }
    }

    const fn sort_rank(self) -> u8 {
        match self {
            Self::Running => 0,
            Self::Detected => 1,
            Self::Supported => 2,
        }
    }
}

/// Static capability and matching metadata for one supported coding agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportedCodingAgent {
    /// Stable agent identifier (matches `HarnessSignature::id` when monitored).
    pub id: String,
    /// Human-readable display name (sourced from `signatures.toml` for monitored harnesses).
    pub display_name: String,
    /// Agent category/type.
    pub category: SupportedAgentCategory,
    /// Exact capabilities Broomie implements for this agent.
    pub capabilities: Vec<SupportedAgentCapability>,
    /// Stable i18n key for the summary of what Broomie monitors/cleans/inspects.
    ///
    /// `broomie-core` does not depend on `broomie-i18n` (MCP must stay i18n-free), so the
    /// catalog carries the key and each frontend resolves it with `broomie_i18n::tr`.
    pub hint_key: String,
}

/// Cataloged coding agent resolved against live process, storage, and audit telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSupportedAgent {
    pub agent: SupportedCodingAgent,
    pub status: SupportedAgentLiveStatus,
    pub running_process_count: usize,
    pub detected_storage_count: usize,
    pub detected_storage_bytes: u64,
}

/// Aggregated Supported Coding Agents directory with live status tallies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportedAgentsDirectory {
    pub agents: Vec<ResolvedSupportedAgent>,
    pub total_supported: usize,
    pub running_count: usize,
    pub detected_count: usize,
    pub active_count: usize,
}

struct AgentMetadataRow {
    id: &'static str,
    fallback_name: &'static str,
    category: SupportedAgentCategory,
    has_process_monitor: bool,
    has_storage_cleanup: bool,
    has_config_mcp_inspection: bool,
    hint_key: &'static str,
    storage_agent_names: &'static [&'static str],
    single_cleaner_ids: &'static [&'static str],
    path_markers: &'static [&'static str],
}

const AGENT_METADATA_TABLE: &[AgentMetadataRow] = &[
    AgentMetadataRow {
        id: "claude",
        fallback_name: "Claude Code",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.claude",
        storage_agent_names: &[
            "Claude Code",
            "Claude Code Native Version",
            "Claude Code Plugin Cache",
        ],
        single_cleaner_ids: &[],
        path_markers: &[
            "/.claude/",
            "/.claude.json",
            "claude-cli-nodejs",
            "/tmp/claude",
        ],
    },
    AgentMetadataRow {
        id: "codex",
        fallback_name: "OpenAI Codex CLI",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.codex",
        storage_agent_names: &["Codex SQLite DB", "Codex CLI"],
        single_cleaner_ids: &["rule:agent.codex"],
        path_markers: &["/.codex/"],
    },
    AgentMetadataRow {
        id: "opencode",
        fallback_name: "OpenCode",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.opencode",
        storage_agent_names: &["OpenCode", "OpenCode DB", "OpenCode Snapshot"],
        single_cleaner_ids: &["rule:agent.opencode"],
        path_markers: &["/opencode/"],
    },
    AgentMetadataRow {
        id: "gemini",
        fallback_name: "Gemini CLI",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.gemini",
        storage_agent_names: &[],
        single_cleaner_ids: &["rule:agent.gemini"],
        path_markers: &[
            "/.gemini/settings.json",
            "/.gemini/config/",
            "/.gemini/oauth_creds.json",
            "/.gemini/tmp",
            "/cache/gemini",
            "/caches/gemini",
        ],
    },
    AgentMetadataRow {
        id: "antigravity",
        fallback_name: "Antigravity",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.antigravity",
        storage_agent_names: &[
            "Antigravity",
            "Antigravity Orphan Workspace",
            "Antigravity Browser Recordings",
            "Antigravity CLI Conversations",
            "Antigravity CLI Conversations (Compact)",
            "Antigravity CLI Summary DB",
            "Antigravity CLI Scratch",
            "Antigravity CLI Crashes",
            "Antigravity CLI Logs",
            "Antigravity CLI Temp Snapshot",
        ],
        single_cleaner_ids: &["rule:agent.antigravity"],
        path_markers: &["/antigravity/", "/antigravity-cli/"],
    },
    AgentMetadataRow {
        id: "cursor",
        fallback_name: "Cursor Agent",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.cursor",
        storage_agent_names: &["Cursor", "Cursor Chats DB", "Cursor Orphan Workspace"],
        single_cleaner_ids: &["rule:app.cursor"],
        path_markers: &["/.cursor/", "/cursor/"],
    },
    AgentMetadataRow {
        id: "windsurf",
        fallback_name: "Windsurf / Codeium",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.windsurf",
        storage_agent_names: &["Windsurf", "Windsurf Orphan Workspace"],
        single_cleaner_ids: &["rule:agent.windsurf"],
        path_markers: &["/.windsurf/", "/.codeium/", "/windsurf/"],
    },
    AgentMetadataRow {
        id: "aider",
        fallback_name: "Aider",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.aider",
        storage_agent_names: &["Aider"],
        single_cleaner_ids: &["rule:agent.aider"],
        path_markers: &["/.aider", "/aider/"],
    },
    AgentMetadataRow {
        id: "goose",
        fallback_name: "Goose",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.goose",
        storage_agent_names: &["Goose Sessions DB"],
        single_cleaner_ids: &["rule:agent.goose"],
        path_markers: &["/goose/"],
    },
    AgentMetadataRow {
        id: "cline",
        fallback_name: "Cline",
        category: SupportedAgentCategory::IdeExtension,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.cline",
        storage_agent_names: &["Cline"],
        single_cleaner_ids: &[],
        path_markers: &["/.cline/", "saoudrizwan.claude-dev"],
    },
    AgentMetadataRow {
        id: "roo",
        fallback_name: "Roo Code",
        category: SupportedAgentCategory::IdeExtension,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.roo",
        storage_agent_names: &["Roo Code"],
        single_cleaner_ids: &[],
        path_markers: &["/.roo/", "rooveterinaryinc.roo-cline"],
    },
    AgentMetadataRow {
        id: "amp",
        fallback_name: "Sourcegraph Amp",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.amp",
        storage_agent_names: &[],
        single_cleaner_ids: &["rule:agent.amp"],
        path_markers: &["/amp/"],
    },
    AgentMetadataRow {
        id: "copilot",
        fallback_name: "GitHub Copilot CLI",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.copilot",
        storage_agent_names: &["Copilot Session Store", "Copilot CLI Logs"],
        single_cleaner_ids: &["rule:agent.copilot"],
        path_markers: &["/.copilot/", "/copilot/"],
    },
    AgentMetadataRow {
        id: "orca",
        fallback_name: "Orca Agent",
        category: SupportedAgentCategory::Orchestrator,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.orca",
        storage_agent_names: &[],
        single_cleaner_ids: &["rule:agent.orca"],
        path_markers: &["/.orca/", "/orca/"],
    },
    AgentMetadataRow {
        id: "droid",
        fallback_name: "Factory Droid",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.droid",
        storage_agent_names: &[],
        single_cleaner_ids: &["rule:agent.droid"],
        path_markers: &["/.factory/", "/.droid/", "/factory/"],
    },
    AgentMetadataRow {
        id: "kiro",
        fallback_name: "AWS Kiro / Amazon Q Developer",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.kiro",
        storage_agent_names: &[
            "Kiro",
            "Kiro Orphan Workspace",
            "Kiro CLI DB",
            "Amazon Q DB",
            "Amazon Q",
        ],
        single_cleaner_ids: &["rule:agent.kiro"],
        path_markers: &["/.kiro/", "/kiro/", "/.aws/amazonq/", "/amazon-q/"],
    },
    AgentMetadataRow {
        id: "crush",
        fallback_name: "Charm Crush",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.crush",
        storage_agent_names: &[],
        single_cleaner_ids: &["rule:agent.crush"],
        path_markers: &["/.crush/", "/crush/"],
    },
    AgentMetadataRow {
        id: "pi",
        fallback_name: "Pi Coding Agent",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.pi",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.pi/", "/pi-coding-agent/"],
    },
    AgentMetadataRow {
        id: "vibe",
        fallback_name: "Mistral Vibe",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.vibe",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.vibe/", "/vibe/"],
    },
    AgentMetadataRow {
        id: "qwen",
        fallback_name: "Qwen Code",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.qwen",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.qwen/", "/qwen-code/"],
    },
    AgentMetadataRow {
        id: "auggie",
        fallback_name: "Augment Code Auggie",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.auggie",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.augment/", "/augment/"],
    },
    AgentMetadataRow {
        id: "kilo",
        fallback_name: "Kilo Code",
        category: SupportedAgentCategory::IdeExtension,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.kilo",
        storage_agent_names: &["Kilo Code"],
        single_cleaner_ids: &[],
        path_markers: &["/.kilocode/", "kilocode.kilo-code"],
    },
    AgentMetadataRow {
        id: "devin",
        fallback_name: "Devin CLI",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.devin",
        storage_agent_names: &["Devin Sessions DB"],
        single_cleaner_ids: &["rule:agent.devin"],
        path_markers: &["/.devin/", "/devin/"],
    },
    AgentMetadataRow {
        id: "forgecode",
        fallback_name: "ForgeCode",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.forgecode",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.forgecode/"],
    },
    AgentMetadataRow {
        id: "letta",
        fallback_name: "Letta Code",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.live_process_tree",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.letta/"],
    },
    AgentMetadataRow {
        id: "continue",
        fallback_name: "Continue CLI",
        category: SupportedAgentCategory::IdeExtension,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.continue",
        storage_agent_names: &["Continue Index DB"],
        single_cleaner_ids: &[],
        path_markers: &["/.continue/", "/continue/"],
    },
    AgentMetadataRow {
        id: "plandex",
        fallback_name: "Plandex",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.plandex",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.plandex/"],
    },
    AgentMetadataRow {
        id: "zed",
        fallback_name: "Zed AI Editor",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.zed",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.zed/", "/zed/", "dev.zed.zed"],
    },
    AgentMetadataRow {
        id: "trae",
        fallback_name: "Trae IDE",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.trae",
        storage_agent_names: &["Trae", "Trae Orphan Workspace"],
        single_cleaner_ids: &[],
        path_markers: &["/.trae/", "/trae/"],
    },
    AgentMetadataRow {
        id: "void",
        fallback_name: "Void / PearAI Editor",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.void",
        storage_agent_names: &["Void", "Void Orphan Workspace"],
        single_cleaner_ids: &[],
        path_markers: &["/.void/", "/.void-editor/", "/void/", "/.pearai/"],
    },
    AgentMetadataRow {
        id: "junie",
        fallback_name: "JetBrains Junie",
        category: SupportedAgentCategory::IdeExtension,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.junie",
        storage_agent_names: &[],
        single_cleaner_ids: &["rule:agent.junie"],
        path_markers: &["/.junie/", "/junie/"],
    },
    AgentMetadataRow {
        id: "warp",
        fallback_name: "Warp Terminal / Oz",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.warp",
        storage_agent_names: &["Warp SQLite DB"],
        single_cleaner_ids: &["rule:agent.warp"],
        path_markers: &[
            "/.warp/",
            "/warp-terminal/",
            "dev.warp.warp-stable",
            "/warp/warp/",
        ],
    },
    AgentMetadataRow {
        id: "claude-desktop",
        fallback_name: "Claude Desktop / Cowork",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.claude-desktop",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &[
            "claudefordesktop",
            "/claude desktop/",
            "/application support/claude/",
            "/.config/claude/",
            "/roaming/claude/",
        ],
    },
    AgentMetadataRow {
        id: "conductor",
        fallback_name: "Conductor",
        category: SupportedAgentCategory::Orchestrator,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.conductor",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.conductor/", "/conductor/", "com.conductor.app"],
    },
    AgentMetadataRow {
        id: "superset",
        fallback_name: "Superset",
        category: SupportedAgentCategory::Orchestrator,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.superset",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.superset/", "/superset/"],
    },
    AgentMetadataRow {
        id: "claude-squad",
        fallback_name: "Claude Squad",
        category: SupportedAgentCategory::Orchestrator,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.claude-squad",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.claude-squad/", "/claude-squad/"],
    },
    AgentMetadataRow {
        id: "vibe-kanban",
        fallback_name: "Vibe Kanban",
        category: SupportedAgentCategory::Orchestrator,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.vibe-kanban",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.vibe-kanban/", "/vibe-kanban/"],
    },
    AgentMetadataRow {
        id: "gastown",
        fallback_name: "Gastown",
        category: SupportedAgentCategory::Orchestrator,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.gastown",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.gastown/", "/gastown/"],
    },
    AgentMetadataRow {
        id: "openhands",
        fallback_name: "OpenHands",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.openhands",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.openhands/", "/openhands/"],
    },
    AgentMetadataRow {
        id: "openclaw",
        fallback_name: "OpenClaw",
        category: SupportedAgentCategory::Orchestrator,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.openclaw",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.openclaw/", "/openclaw/", "/.nanoclaw/", "/.zeroclaw/"],
    },
    AgentMetadataRow {
        id: "kimi",
        fallback_name: "Kimi Code CLI",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.kimi",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.kimi/", "/.kimi-cli/"],
    },
    AgentMetadataRow {
        id: "codebuddy",
        fallback_name: "Tencent CodeBuddy",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.codebuddy",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.codebuddy/"],
    },
    AgentMetadataRow {
        id: "rovodev",
        fallback_name: "Atlassian Rovo Dev",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.rovodev",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.rovodev/", "/.config/atlassian/"],
    },
    AgentMetadataRow {
        id: "hermes",
        fallback_name: "Nous Hermes Agent",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.hermes",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.hermes/"],
    },
    AgentMetadataRow {
        id: "qoder",
        fallback_name: "Qoder",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.qoder",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.qoder/", "/Qoder/"],
    },
    AgentMetadataRow {
        id: "iflow",
        fallback_name: "iFlow CLI",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.iflow",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.iflow/"],
    },
    AgentMetadataRow {
        id: "lingma",
        fallback_name: "Alibaba Tongyi Lingma",
        category: SupportedAgentCategory::IdeExtension,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.lingma",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.lingma/", "/Lingma/"],
    },
    AgentMetadataRow {
        id: "tabby",
        fallback_name: "Tabby (Self-Hosted)",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.tabby",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.tabby/"],
    },
    AgentMetadataRow {
        id: "grok",
        fallback_name: "Grok CLI",
        category: SupportedAgentCategory::CliAgent,
        has_process_monitor: true,
        has_storage_cleanup: false,
        has_config_mcp_inspection: false,
        hint_key: "agents.hint.grok",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.grok/"],
    },
    // Editor host covered by AgentStorageCleaner (`IDE_EDITOR_SPECS`), `rules/apps/vscode.toml`,
    // and workspace task hook auditing in `persistence.rs` (not a process-monitored harness).
    AgentMetadataRow {
        id: "vscode",
        fallback_name: "VS Code / Insiders / VSCodium",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: false,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_key: "agents.hint.vscode",
        storage_agent_names: &[
            "VS Code",
            "VS Code Orphan Workspace",
            "VS Code Insiders",
            "VS Code Insiders Orphan Workspace",
            "VSCodium",
            "VSCodium Orphan Workspace",
        ],
        single_cleaner_ids: &["rule:app.vscode"],
        path_markers: &[
            "/code/user/",
            "/code - insiders/user/",
            "/vscodium/user/",
            "/.vscode/",
            "com.microsoft.vscode",
        ],
    },
];

fn build_capabilities(row: &AgentMetadataRow) -> Vec<SupportedAgentCapability> {
    let mut caps = Vec::with_capacity(3);
    if row.has_process_monitor {
        caps.push(SupportedAgentCapability::ProcessMonitor);
    }
    if row.has_storage_cleanup {
        caps.push(SupportedAgentCapability::StorageCleanup);
    }
    if row.has_config_mcp_inspection {
        caps.push(SupportedAgentCapability::ConfigMcpInspection);
    }
    caps
}

fn find_metadata(id: &str) -> Option<&'static AgentMetadataRow> {
    AGENT_METADATA_TABLE.iter().find(|row| row.id == id)
}

/// Returns the canonical Supported Coding Agents catalog, derived directly from
/// [`AgentSignatures::default()`] (`rules/agents/signatures.toml`) plus storage-only editor hosts.
#[must_use]
pub fn supported_coding_agents_catalog() -> Vec<SupportedCodingAgent> {
    let sigs = AgentSignatures::default();
    let mut out = Vec::with_capacity(sigs.harnesses().len() + 1);
    let mut seen_ids = HashSet::new();

    for harness in sigs.harnesses() {
        seen_ids.insert(harness.id.as_str());
        if let Some(meta) = find_metadata(&harness.id) {
            out.push(SupportedCodingAgent {
                id: harness.id.clone(),
                display_name: harness.name.clone(),
                category: meta.category,
                capabilities: build_capabilities(meta),
                hint_key: meta.hint_key.to_string(),
            });
        } else {
            out.push(SupportedCodingAgent {
                id: harness.id.clone(),
                display_name: harness.name.clone(),
                category: SupportedAgentCategory::CliAgent,
                capabilities: vec![SupportedAgentCapability::ProcessMonitor],
                hint_key: "agents.hint.live_process_tree".to_string(),
            });
        }
    }

    for meta in AGENT_METADATA_TABLE {
        if !seen_ids.contains(meta.id) {
            out.push(SupportedCodingAgent {
                id: meta.id.to_string(),
                display_name: meta.fallback_name.to_string(),
                category: meta.category,
                capabilities: build_capabilities(meta),
                hint_key: meta.hint_key.to_string(),
            });
        }
    }

    out
}

/// Resolves every supported coding agent against live scanned processes, agent storage entries,
/// cleaner items, and secret/MCP hygiene findings.
///
/// Results are sorted with `Running` first, then `Detected`, then `Supported` (preserving
/// canonical catalog order within each status tier).
#[must_use]
pub fn resolve_supported_coding_agents(
    agent_tree: Option<&AgentTreeSnapshot>,
    agent_storage: Option<&AgentStorageReport>,
    clean_items: &[CleanItem],
    secret_hygiene: Option<&SecretHygieneReport>,
) -> SupportedAgentsDirectory {
    let catalog = supported_coding_agents_catalog();

    let mut running_counts: HashMap<String, usize> = HashMap::new();
    if let Some(snapshot) = agent_tree {
        for root in &snapshot.roots {
            tally_running_harnesses(root, &mut running_counts);
        }
    }

    let mut storage_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut storage_bytes: HashMap<&'static str, u64> = HashMap::new();

    if let Some(report) = agent_storage {
        for entry in &report.entries {
            let norm_path = normalize_path(&entry.path);
            for meta in AGENT_METADATA_TABLE {
                if meta
                    .storage_agent_names
                    .contains(&entry.agent_name.as_str())
                    || path_matches_any(&norm_path, meta.path_markers)
                {
                    *storage_counts.entry(meta.id).or_insert(0) += 1;
                    *storage_bytes.entry(meta.id).or_insert(0) += entry.size_bytes;
                }
            }
        }
    }

    for item in clean_items {
        // Avoid double-counting `ai.agent_storage` items when `agent_storage` report is present.
        if agent_storage.is_some() && item.cleaner_id == "ai.agent_storage" {
            continue;
        }
        let norm_path = normalize_path(&item.path);
        for meta in AGENT_METADATA_TABLE {
            let cleaner_hit = meta.single_cleaner_ids.contains(&item.cleaner_id.as_str());
            let path_hit = path_matches_any(&norm_path, meta.path_markers);
            if cleaner_hit || path_hit {
                *storage_counts.entry(meta.id).or_insert(0) += 1;
                *storage_bytes.entry(meta.id).or_insert(0) += item.size_bytes;
            }
        }
    }

    if let Some(hygiene) = secret_hygiene {
        for finding in &hygiene.findings {
            let norm_path = normalize_path(&finding.path);
            for meta in AGENT_METADATA_TABLE {
                if path_matches_any(&norm_path, meta.path_markers) {
                    *storage_counts.entry(meta.id).or_insert(0) += 1;
                }
            }
        }
    }

    let total_supported = catalog.len();
    let mut running_count = 0usize;
    let mut detected_count = 0usize;

    let mut indexed: Vec<(usize, ResolvedSupportedAgent)> = catalog
        .into_iter()
        .enumerate()
        .map(|(idx, agent)| {
            let pid_count = running_counts.get(&agent.id).copied().unwrap_or(0);
            let st_count = storage_counts.get(agent.id.as_str()).copied().unwrap_or(0);
            let st_bytes = storage_bytes.get(agent.id.as_str()).copied().unwrap_or(0);

            let status = if pid_count > 0 {
                running_count += 1;
                SupportedAgentLiveStatus::Running
            } else if st_count > 0 {
                detected_count += 1;
                SupportedAgentLiveStatus::Detected
            } else {
                SupportedAgentLiveStatus::Supported
            };

            (
                idx,
                ResolvedSupportedAgent {
                    agent,
                    status,
                    running_process_count: pid_count,
                    detected_storage_count: st_count,
                    detected_storage_bytes: st_bytes,
                },
            )
        })
        .collect();

    indexed.sort_by_key(|(idx, resolved)| (resolved.status.sort_rank(), *idx));
    let agents = indexed.into_iter().map(|(_, r)| r).collect();

    SupportedAgentsDirectory {
        agents,
        total_supported,
        running_count,
        detected_count,
        active_count: running_count + detected_count,
    }
}

fn tally_running_harnesses(node: &AgentNode, out: &mut HashMap<String, usize>) {
    *out.entry(node.harness_id.clone()).or_insert(0) += 1;
    for child in &node.children {
        tally_running_harnesses(child, out);
    }
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn path_matches_any(norm_path: &str, markers: &[&str]) -> bool {
    markers.iter().any(|marker| {
        if marker.ends_with('/') {
            norm_path.contains(marker) || norm_path.ends_with(marker.trim_end_matches('/'))
        } else {
            norm_path.contains(marker)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letta_does_not_reuse_forgecode_hint_key() {
        let catalog = supported_coding_agents_catalog();
        let letta = catalog
            .iter()
            .find(|a| a.id == "letta")
            .expect("letta in catalog");
        assert_ne!(letta.hint_key, "agents.hint.forgecode");
        assert_eq!(letta.hint_key, "agents.hint.live_process_tree");
    }
}
