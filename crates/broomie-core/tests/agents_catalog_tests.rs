use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use broomie_core::analyzer::{
    SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
};
use broomie_core::cleaners::{
    AgentStorageEntry, AgentStorageKind, AgentStorageReport, CleanItem, CleanMethod,
    CleanerCategory, RiskLevel, load_rules,
};
use broomie_core::monitor::{AgentNode, AgentRole, AgentSignatures, AgentState, AgentTreeSnapshot};
use broomie_core::platform::StandardPaths;
use broomie_core::{
    SupportedAgentCapability, SupportedAgentLiveStatus, resolve_supported_coding_agents,
    supported_coding_agents_catalog,
};
use chrono::Utc;
use tempfile::TempDir;

#[test]
fn catalog_is_strictly_synced_with_agent_signatures_and_cleaners() {
    let sigs = AgentSignatures::default();
    let catalog = supported_coding_agents_catalog();

    assert!(
        catalog.len() >= sigs.harnesses().len(),
        "catalog must cover at least every signature harness"
    );

    let mut seen_ids = HashSet::new();
    let mut seen_names = HashSet::new();
    for entry in &catalog {
        assert!(
            seen_ids.insert(entry.id.as_str()),
            "duplicate catalog agent id: {}",
            entry.id
        );
        assert!(
            seen_names.insert(entry.display_name.as_str()),
            "duplicate catalog display name: {}",
            entry.display_name
        );
        assert!(!entry.capabilities.is_empty(), "{}", entry.id);
        assert!(!entry.hint_key.trim().is_empty(), "{}", entry.id);
        assert!(
            entry.hint_key.starts_with("agents.hint."),
            "{} hint_key must be an agents.hint.* i18n key, got {:?}",
            entry.id,
            entry.hint_key
        );
    }

    let by_id: HashMap<&str, _> = catalog.iter().map(|c| (c.id.as_str(), c)).collect();

    // Every HarnessSignature in rules/agents/signatures.toml must be in catalog with ProcessMonitor.
    for harness in sigs.harnesses() {
        let entry = by_id.get(harness.id.as_str()).unwrap_or_else(|| {
            panic!(
                "harness `{}` ({}) from rules/agents/signatures.toml is missing in catalog",
                harness.id, harness.name
            )
        });
        assert_eq!(entry.display_name, harness.name);
        assert!(
            entry
                .capabilities
                .contains(&SupportedAgentCapability::ProcessMonitor),
            "harness `{}` must declare ProcessMonitor",
            harness.id
        );
    }

    // Harnesses with no cleaner rules or storage cleaners must NOT overclaim StorageCleanup.
    for monitor_only_id in ["forgecode", "letta", "plandex"] {
        let entry = by_id[monitor_only_id];
        assert!(
            !entry
                .capabilities
                .contains(&SupportedAgentCapability::StorageCleanup),
            "{monitor_only_id} has no cleaner rule and should not declare StorageCleanup"
        );
    }

    // VS Code host is covered for storage cleanup & hook auditing, not process-harness monitoring.
    let vscode = by_id["vscode"];
    assert!(
        !vscode
            .capabilities
            .contains(&SupportedAgentCapability::ProcessMonitor)
    );
    assert!(
        vscode
            .capabilities
            .contains(&SupportedAgentCapability::StorageCleanup)
    );
    assert!(
        vscode
            .capabilities
            .contains(&SupportedAgentCapability::ConfigMcpInspection)
    );

    // Every embedded AiAgent rule (except shared helper cache rule `agent.caches`) must map to
    // catalog entries that declare StorageCleanup.
    let tmp = TempDir::new().expect("tempdir");
    let rules = load_rules(&StandardPaths::for_home(tmp.path().to_path_buf())).expect("load rules");
    let ai_rules: Vec<_> = rules
        .into_iter()
        .filter(|r| r.category == CleanerCategory::AiAgent && r.id != "agent.caches")
        .collect();
    assert!(!ai_rules.is_empty());

    let all_rule_procs: Vec<String> = ai_rules
        .iter()
        .flat_map(|r| r.process_names.iter().map(|p| p.to_ascii_lowercase()))
        .collect();

    for harness in sigs.harnesses() {
        let has_rule_proc = harness
            .process_names
            .iter()
            .any(|proc_name| all_rule_procs.contains(&proc_name.to_ascii_lowercase()));
        if has_rule_proc {
            let entry = by_id[harness.id.as_str()];
            assert!(
                entry
                    .capabilities
                    .contains(&SupportedAgentCapability::StorageCleanup),
                "harness `{}` has a matching AiAgent cleaner rule and must declare StorageCleanup",
                harness.id
            );
        }
    }
}

#[test]
fn resolve_supported_coding_agents_cross_references_running_detected_and_avoids_false_positives() {
    let snapshot = AgentTreeSnapshot {
        captured_at: Utc::now(),
        roots: vec![AgentNode {
            pid: 101,
            ppid: Some(1),
            pgid: Some(101),
            harness_id: "claude".to_string(),
            name: "claude".to_string(),
            role: AgentRole::Harness,
            state: AgentState::Active,
            reason: "Running".to_string(),
            cwd: None,
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 1.0,
            memory_bytes: 64 * 1024 * 1024,
            age_secs: 30,
            start_time_secs: 1000,
            children: vec![AgentNode {
                pid: 102,
                ppid: Some(101),
                pgid: Some(101),
                harness_id: "claude".to_string(),
                name: "mcp-server".to_string(),
                role: AgentRole::McpServer,
                state: AgentState::Active,
                reason: "Running".to_string(),
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                cpu_percent: 0.2,
                memory_bytes: 16 * 1024 * 1024,
                age_secs: 20,
                start_time_secs: 1001,
                children: Vec::new(),
            }],
        }],
        total_agents: 2,
        active_count: 2,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
    };

    let storage_report = AgentStorageReport {
        entries: vec![
            AgentStorageEntry {
                id: "st-1".to_string(),
                agent_name: "Antigravity Browser Recordings".to_string(),
                kind: AgentStorageKind::Other,
                path: PathBuf::from("/home/dev/.gemini/antigravity/browser_recordings/rec1"),
                size_bytes: 12_000_000,
                item_count: 4,
                age_days: 20,
                safe_action_hint: "stale recording".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "st-2".to_string(),
                agent_name: "VS Code".to_string(),
                kind: AgentStorageKind::CursorStateDb,
                path: PathBuf::from("/home/dev/.config/Code/User/globalStorage/state.vscdb"),
                size_bytes: 150_000_000,
                item_count: 1,
                age_days: 1,
                safe_action_hint: "vacuum".to_string(),
                can_vacuum: true,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
        ],
        total_bytes: 162_000_000,
        advisories: Vec::new(),
    };

    // Grouped rule `rule:agent.pi_vibe_qwen_augment` with only a `.qwen/` path must detect ONLY `qwen`,
    // not `pi`, `vibe`, or `auggie`.
    let clean_items = vec![CleanItem {
        id: "qwen-logs".to_string(),
        cleaner_id: "rule:agent.pi_vibe_qwen_augment".to_string(),
        label: "Qwen logs".to_string(),
        path: PathBuf::from("/home/dev/.qwen/logs"),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 3,
        category: CleanerCategory::AiAgent,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }];

    let secret_hygiene = SecretHygieneReport {
        findings: vec![SecretHygieneFinding {
            id: "sh-1".to_string(),
            kind: SecretFindingKind::AgentMcpPlaintextSecret,
            severity: SecretSeverity::High,
            rule_id: "mcp_secret".to_string(),
            path: PathBuf::from("/home/dev/.cursor/mcp.json"),
            line_number: Some(4),
            redacted_preview: "sk-****12".to_string(),
            remediation: "Use env var".to_string(),
            can_fix_permissions: false,
        }],
        scanned_files: 10,
        high_count: 1,
        medium_count: 0,
        low_count: 0,
    };

    let dir = resolve_supported_coding_agents(
        Some(&snapshot),
        Some(&storage_report),
        &clean_items,
        Some(&secret_hygiene),
    );

    assert_eq!(dir.running_count, 1);
    assert_eq!(dir.detected_count, 4); // antigravity, vscode, qwen, cursor
    assert_eq!(dir.active_count, 5);

    let find = |id: &str| dir.agents.iter().find(|a| a.agent.id == id).unwrap();

    let claude = find("claude");
    assert_eq!(claude.status, SupportedAgentLiveStatus::Running);
    assert_eq!(claude.running_process_count, 2);

    let antigravity = find("antigravity");
    assert_eq!(antigravity.status, SupportedAgentLiveStatus::Detected);
    assert_eq!(antigravity.detected_storage_bytes, 12_000_000);

    // Crucial: ~/.gemini/antigravity/... must NOT falsely mark Gemini CLI as Detected.
    assert_eq!(find("gemini").status, SupportedAgentLiveStatus::Supported);

    assert_eq!(find("vscode").status, SupportedAgentLiveStatus::Detected);
    assert_eq!(find("qwen").status, SupportedAgentLiveStatus::Detected);
    assert_eq!(find("cursor").status, SupportedAgentLiveStatus::Detected);

    // Grouped rule siblings stay Supported.
    assert_eq!(find("pi").status, SupportedAgentLiveStatus::Supported);
    assert_eq!(find("vibe").status, SupportedAgentLiveStatus::Supported);
    assert_eq!(find("auggie").status, SupportedAgentLiveStatus::Supported);

    // Ordering: Running first, then Detected, then Supported.
    assert_eq!(dir.agents[0].status, SupportedAgentLiveStatus::Running);
    assert_eq!(dir.agents[1].status, SupportedAgentLiveStatus::Detected);
    assert_eq!(
        dir.agents.last().unwrap().status,
        SupportedAgentLiveStatus::Supported
    );
}
