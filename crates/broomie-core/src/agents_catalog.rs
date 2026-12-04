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
    /// Concise English summary of what Broomie monitors/cleans/inspects.
    pub hint_en: String,
    /// Concise Vietnamese summary of what Broomie monitors/cleans/inspects.
    pub hint_vi: String,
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
    hint_en: &'static str,
    hint_vi: &'static str,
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
        hint_en: "Process tree, ACP/sandbox tracking, stale transcripts & plugin cache cleanup, settings/hooks audit",
        hint_vi: "Cây tiến trình, ACP/sandbox, dọn transcript & plugin cache, kiểm tra settings/hooks",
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
        hint_en: "Process & ACP tracking, SQLite VACUUM, TRACE bloat advisory, config & auth audit",
        hint_vi: "Theo dõi tiến trình & ACP, SQLite VACUUM, cảnh báo TRACE, kiểm tra config & auth",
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
        hint_en: "Process & worktree tracking, SQLite VACUUM, shadow-Git snapshot cleanup, config/auth audit",
        hint_vi: "Theo dõi tiến trình & worktree, SQLite VACUUM, dọn snapshot shadow-Git, kiểm tra config/auth",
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
        hint_en: "Process monitoring, temp cache cleanup, settings, MCP & OAuth credential audit",
        hint_vi: "Giám sát tiến trình, dọn bộ nhớ tạm, kiểm tra settings, MCP & OAuth",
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
        hint_en: "IDE/agent process monitor, SQLite VACUUM, orphan workspaces & browser recordings cleanup",
        hint_vi: "Giám sát IDE/agent, SQLite VACUUM, dọn workspace mồ côi & bản ghi trình duyệt",
        storage_agent_names: &[
            "Antigravity",
            "Antigravity Orphan Workspace",
            "Antigravity Browser Recordings",
        ],
        single_cleaner_ids: &["rule:agent.antigravity"],
        path_markers: &["/antigravity/"],
    },
    AgentMetadataRow {
        id: "cursor",
        fallback_name: "Cursor Agent",
        category: SupportedAgentCategory::AiIde,
        has_process_monitor: true,
        has_storage_cleanup: true,
        has_config_mcp_inspection: true,
        hint_en: "IDE/agent & worktree monitor, state/chats SQLite VACUUM, caches & mcp.json audit",
        hint_vi: "Giám sát IDE/agent & worktree, SQLite VACUUM state/chats, dọn cache & kiểm tra mcp.json",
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
        hint_en: "IDE & language server monitor, SQLite VACUUM, Cascade caches & mcp_config.json audit",
        hint_vi: "Giám sát IDE & language server, SQLite VACUUM, dọn cache Cascade & kiểm tra mcp_config.json",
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
        hint_en: "Process monitoring and ctags/repo-map cache cleanup (preserves chat history)",
        hint_vi: "Giám sát tiến trình và dọn bộ nhớ đệm ctags/repo-map (giữ nguyên lịch sử chat)",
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
        hint_en: "CLI & goosed daemon monitor, sessions.db VACUUM, caches & secrets.yaml audit",
        hint_vi: "Giám sát CLI & daemon goosed, VACUUM sessions.db, dọn cache & kiểm tra secrets.yaml",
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
        hint_en: "Process & worktree tracking, shadow-Git task checkpoints & extension cache cleanup",
        hint_vi: "Theo dõi tiến trình & worktree, dọn checkpoint shadow-Git & cache tiện ích",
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
        hint_en: "Process monitoring, shadow-Git task checkpoints & extension cache cleanup",
        hint_vi: "Giám sát tiến trình, dọn checkpoint shadow-Git & cache tiện ích",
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
        hint_en: "Process monitoring, cache & log cleanup, and secrets.json permission audit",
        hint_vi: "Giám sát tiến trình, dọn cache & log, kiểm tra quyền tệp secrets.json",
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
        hint_en: "Process monitor, session-store.db VACUUM, CLI cache cleanup & MCP config audit",
        hint_vi: "Giám sát tiến trình, VACUUM session-store.db, dọn cache CLI & kiểm tra cấu hình MCP",
        storage_agent_names: &["Copilot Session Store"],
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
        hint_en: "Process monitoring and AppImage/runtime cache cleanup",
        hint_vi: "Giám sát tiến trình và dọn bộ nhớ đệm AppImage/runtime",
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
        hint_en: "Process monitor, logs/cache cleanup, and Factory MCP/settings/auth audit",
        hint_vi: "Giám sát tiến trình, dọn log/cache và kiểm tra MCP/settings/auth của Factory",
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
        hint_en: "IDE & CLI monitor, SQLite VACUUM, shadow-Git cleanup, MCP & hooks audit",
        hint_vi: "Giám sát IDE & CLI, SQLite VACUUM, dọn shadow-Git, kiểm tra MCP & hooks",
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
        hint_en: "Process monitoring and Crush cache/log cleanup",
        hint_vi: "Giám sát tiến trình và dọn cache/log của Crush",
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
        hint_en: "Process monitor, logs/cache cleanup, and agent auth/MCP config audit",
        hint_vi: "Giám sát tiến trình, dọn log/cache và kiểm tra auth/MCP của agent",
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
        hint_en: "CLI & ACP adapter monitor, cache/log cleanup, and config/.env hygiene audit",
        hint_vi: "Giám sát CLI & ACP adapter, dọn cache/log và kiểm tra config/.env",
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
        hint_en: "Process monitor, logs/cache cleanup, and settings/OAuth credential audit",
        hint_vi: "Giám sát tiến trình, dọn log/cache và kiểm tra settings/OAuth",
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
        hint_en: "Process monitor, logs/cache cleanup, and session.json permission audit",
        hint_vi: "Giám sát tiến trình, dọn log/cache và kiểm tra quyền session.json",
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
        hint_en: "Process monitor, shadow-Git task checkpoints & extension cache cleanup",
        hint_vi: "Giám sát tiến trình, dọn checkpoint shadow-Git & cache tiện ích",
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
        hint_en: "Process monitor, sessions.db SQLite VACUUM & cache/temp log cleanup",
        hint_vi: "Giám sát tiến trình, SQLite VACUUM sessions.db & dọn cache/log tạm",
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
        hint_en: "Live process tree, CPU/memory tracking & anomaly reaping",
        hint_vi: "Theo dõi cây tiến trình, CPU/RAM & xử lý tiến trình bất thường",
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
        hint_en: "Live process tree, CPU/memory tracking & anomaly reaping",
        hint_vi: "Theo dõi cây tiến trình, CPU/RAM & xử lý tiến trình bất thường",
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
        hint_en: "CLI/extension monitor, index.sqlite VACUUM & logs/cache cleanup",
        hint_vi: "Giám sát CLI/tiện ích, VACUUM index.sqlite & dọn log/cache",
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
        hint_en: "CLI & plandex-server daemon process monitoring & anomaly reaping",
        hint_vi: "Giám sát tiến trình CLI & daemon plandex-server, xử lý bất thường",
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
        hint_en: "Editor/agent process & ACP bridge monitor, and Zed cache/log cleanup",
        hint_vi: "Giám sát trình soạn thảo/agent & cầu nối ACP, dọn cache/log của Zed",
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
        hint_en: "IDE monitor, SQLite VACUUM, orphan workspaces, caches, MCP & hooks audit",
        hint_vi: "Giám sát IDE, SQLite VACUUM, dọn workspace mồ côi, cache, kiểm tra MCP & hooks",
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
        hint_en: "IDE monitor, state.vscdb SQLite VACUUM, orphan workspaces & cache cleanup",
        hint_vi: "Giám sát IDE, SQLite VACUUM state.vscdb, dọn workspace mồ côi & cache",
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
        hint_en: "Junie/Matterhorn process monitor and JetBrains Junie cache/log cleanup",
        hint_vi: "Giám sát tiến trình Junie/Matterhorn và dọn cache/log JetBrains Junie",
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
        hint_en: "Terminal/Oz agent monitor, warp.sqlite VACUUM & cache/log cleanup",
        hint_vi: "Giám sát terminal/Oz agent, VACUUM warp.sqlite & dọn cache/log",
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
        hint_en: "App & Cowork VM monitor, Electron cache cleanup & claude_desktop_config.json audit",
        hint_vi: "Giám sát ứng dụng & Cowork VM, dọn cache Electron & kiểm tra claude_desktop_config.json",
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
        hint_en: "Multi-agent orchestrator & workspace monitor, and app cache/log cleanup",
        hint_vi: "Giám sát điều phối đa agent & workspace, dọn cache/log ứng dụng",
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
        hint_en: "Orchestrator & worktree monitor, and Superset cache/log cleanup",
        hint_vi: "Giám sát điều phối & worktree, dọn cache/log của Superset",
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
        hint_en: "Orchestrator & worktree monitor, and Claude Squad cache/log cleanup",
        hint_vi: "Giám sát điều phối & worktree, dọn cache/log của Claude Squad",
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
        hint_en: "Orchestrator & worktree monitor, and Vibe Kanban cache/log cleanup",
        hint_vi: "Giám sát điều phối & worktree, dọn cache/log của Vibe Kanban",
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
        hint_en: "Orchestrator & worktree monitor, and Gastown cache cleanup",
        hint_vi: "Giám sát điều phối & worktree, dọn cache của Gastown",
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
        hint_en: "Agent, sandbox runtime & container monitor, plus logs/cache cleanup",
        hint_vi: "Giám sát agent, sandbox runtime & container, dọn log/cache",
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
        hint_en: "Gateway daemon & NanoClaw/ZeroClaw monitor, cache cleanup & openclaw.json audit",
        hint_vi: "Giám sát daemon gateway & NanoClaw/ZeroClaw, dọn cache & kiểm tra openclaw.json",
        storage_agent_names: &[],
        single_cleaner_ids: &[],
        path_markers: &["/.openclaw/", "/openclaw/", "/.nanoclaw/", "/.zeroclaw/"],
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
        hint_en: "state.vscdb VACUUM, orphan workspaceStorage cleanup & folderOpen task hook audit",
        hint_vi: "SQLite VACUUM state.vscdb, dọn workspaceStorage mồ côi & kiểm tra task hook folderOpen",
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
                hint_en: meta.hint_en.to_string(),
                hint_vi: meta.hint_vi.to_string(),
            });
        } else {
            out.push(SupportedCodingAgent {
                id: harness.id.clone(),
                display_name: harness.name.clone(),
                category: SupportedAgentCategory::CliAgent,
                capabilities: vec![SupportedAgentCapability::ProcessMonitor],
                hint_en: "Live process tree, CPU/memory tracking & anomaly reaping".to_string(),
                hint_vi: "Theo dõi cây tiến trình, CPU/RAM & xử lý tiến trình bất thường"
                    .to_string(),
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
                hint_en: meta.hint_en.to_string(),
                hint_vi: meta.hint_vi.to_string(),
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
