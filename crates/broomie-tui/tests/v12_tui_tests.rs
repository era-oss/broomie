use std::path::PathBuf;

use broomie_core::analyzer::{
    DiskTreeNode, DiskTreeScanExtras, McpBaselineStatus, McpCapabilityTag, McpFindingCategory,
    McpSecurityFinding, McpSecurityReport, McpSecuritySeverity, McpServerDiscovered,
    NodeProvenanceFlags,
};
use broomie_core::monitor::{
    AgentUsageReport, CausalEdge, CausalEdgeKind, CausalForensicsGraph, CausalNode, CausalNodeKind,
    CausalSpikeAttribution, DailyUsageSummary, ForensicsRemediationAction, HarnessUsageSummary,
    McpAlertSeverity, McpContextBloatAlert, McpFirewallAlert, McpFirewallReport, McpViolationKind,
    RollingQuotaWindow, UsageTokenTotals,
};
use broomie_core::{
    AgentFlightSessionSummary, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    HelperServiceStatus, Language, MockCoreBackend, SignedCleanupProposal,
};
use broomie_tui::app::SETTINGS_COUNT;
use broomie_tui::{
    Action, AgentsSubView, AppState, ConfirmAction, DiskSubView, RadarSubView, SettingsGroup,
    TabId, ToolsSubView, TuiEffect, map_key_event, render_app,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let area = *buf.area();
    let mut out = String::new();
    for y in area.y..area.y + area.height {
        for x in area.x..area.x + area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn render_to_string(state: &mut AppState, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("test terminal");
    terminal
        .draw(|frame| render_app(frame, state))
        .expect("render app");
    buffer_text(&terminal)
}

fn new_state(tab: TabId) -> AppState {
    let mock = MockCoreBackend::new();
    AppState::new(mock.profile(), mock.config(), mock.paths(), Some(tab))
}

#[test]
fn agents_command_center_v2_subviews_and_catalog_overlay_render_and_dispatch() {
    let mut state = new_state(TabId::Agents);

    // Default Live Tree + `[g]` Supported Agents (40+) overlay toggle
    assert_eq!(state.agents_subview, AgentsSubView::Agents);
    assert!(!state.agents_catalog_open);
    let g_key = KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE);
    assert_eq!(map_key_event(g_key, &state), Action::ToggleAgentsCatalog);
    state.apply_action(Action::ToggleAgentsCatalog);
    assert!(state.agents_catalog_open);
    let catalog_en = render_to_string(&mut state, 140, 42);
    assert!(catalog_en.contains("Supported Coding Agents Catalog"));
    state.apply_action(Action::Cancel);
    assert!(!state.agents_catalog_open);

    // UsageCost subview: navigation dispatches ScanAgentUsage, event populates UI
    let eff = state.apply_action(Action::SelectAgentsSubView(AgentsSubView::UsageCost));
    assert_eq!(state.agents_subview, AgentsSubView::UsageCost);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanAgentUsage {
            persist_offsets: true
        })
    )));
    state.apply_event(CoreEvent::AgentUsageReady(Box::new(AgentUsageReport {
        generated_at: Utc::now(),
        totals: UsageTokenTotals {
            input_tokens: 1200,
            output_tokens: 340,
            cache_create_tokens: 5000,
            cache_read_tokens: 18000,
            total_tokens: 24540,
            prompt_cache_hit_ratio_pct: 74.4,
            estimated_usd: 1.2345,
        },
        rolling_window: RollingQuotaWindow {
            window_hours: 5,
            window_tokens: 24540,
            window_usd: 1.2345,
            burn_rate_usd_per_hour: 0.45,
            burn_rate_tokens_per_min: 180.0,
            estimated_minutes_to_limit: Some(120),
            window_reset_at: None,
        },
        by_harness: vec![HarnessUsageSummary {
            harness_id: "claude".to_string(),
            totals: UsageTokenTotals {
                total_tokens: 24540,
                estimated_usd: 1.2345,
                prompt_cache_hit_ratio_pct: 74.4,
                ..UsageTokenTotals::default()
            },
            file_count: 3,
            last_activity_at: Some(Utc::now()),
        }],
        by_project: Vec::new(),
        by_day: vec![DailyUsageSummary {
            day: "2026-12-06".to_string(),
            totals: UsageTokenTotals {
                total_tokens: 24540,
                estimated_usd: 1.2345,
                ..UsageTokenTotals::default()
            },
        }],
        mcp_bloat_alerts: vec![McpContextBloatAlert {
            harness_id: "claude".to_string(),
            session_id: "sess-bloat".to_string(),
            project_path: None,
            cache_create_tokens: 25000,
            context_tokens: 40000,
            reason: "Oversized turn-1 MCP schema".to_string(),
            detected_at: Utc::now(),
        }],
        unpriced_model_count: 0,
        files_scanned: 3,
        files_cache_hit: 1,
        statusline_compact: "$1.23".to_string(),
    })));
    let usage_out = render_to_string(&mut state, 140, 42);
    assert!(usage_out.contains("claude"));
    assert!(usage_out.contains("1.2345"));

    // McpSecurity subview: dispatches AuditMcpSecurity, renders findings & pin baseline
    let eff = state.apply_action(Action::SelectAgentsSubView(AgentsSubView::McpSecurity));
    assert_eq!(state.agents_subview, AgentsSubView::McpSecurity);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::AuditMcpSecurity { .. })
    )));
    state.apply_event(CoreEvent::McpSecurityAuditReady(Box::new(
        McpSecurityReport {
            discovered_configs: vec![PathBuf::from("/tmp/mcp.json")],
            servers: vec![McpServerDiscovered {
                server_id: "srv-fetch".to_string(),
                config_path: PathBuf::from("/tmp/mcp.json"),
                server_name: "fetch".to_string(),
                harness_source: "claude".to_string(),
                transport: "stdio".to_string(),
                command: Some("npx".to_string()),
                args: vec!["-y".to_string(), "mcp-fetch".to_string()],
                url: None,
                env_keys: vec!["API_KEY".to_string()],
                plaintext_secret_keys: vec!["API_KEY".to_string()],
                capabilities: vec![McpCapabilityTag::UntrustedInput],
                entrypoint_cmd: "npx -y mcp-fetch".to_string(),
                entrypoint_blake3: "aa".repeat(16),
                lockfile_blake3: None,
                schema_blake3: Some("bb".repeat(16)),
                tools_count: 2,
                resources_count: 0,
                prompts_count: 0,
                canonical_manifest: None,
                baseline_status: McpBaselineStatus::Drifted,
            }],
            findings: vec![McpSecurityFinding {
                id: "f1".to_string(),
                category: McpFindingCategory::RugPullDrift,
                severity: McpSecuritySeverity::Critical,
                rule_id: "MCP-RUG-001".to_string(),
                server_id: Some("srv-fetch".to_string()),
                server_name: Some("fetch".to_string()),
                path: PathBuf::from("/tmp/mcp.json"),
                detail: "Schema hash changed since baseline".to_string(),
                remediation: "Review diff and re-pin".to_string(),
            }],
            toxic_flows: Vec::new(),
            scanned_skill_files: 4,
            critical_count: 1,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
        },
    )));
    let mcp_out = render_to_string(&mut state, 140, 42);
    assert!(mcp_out.contains("Schema hash changed"));
    let pin_eff = state.apply_action(Action::PinMcpBaseline);
    assert!(pin_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::PinMcpBaseline {
            server_id,
            approve: true
        }) if server_id == "srv-fetch"
    )));
    // `[m]` Keychain migration must open ConfirmModal first, then dispatch on Confirm
    let mig_eff = state.apply_action(Action::MigrateMcpSecret);
    assert!(mig_eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::MigrateMcpSecretToKeychain {
            server_name,
            env_var,
            dry_run: false,
            ..
        }) if server_name == "fetch" && env_var == "API_KEY"
    ));
    let mig_confirm_eff = state.apply_action(Action::Confirm);
    assert!(mig_confirm_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::MigrateMcpSecretToKeychain {
            server_name,
            env_var,
            dry_run: false,
            ..
        }) if server_name == "fetch" && env_var == "API_KEY"
    )));

    // FlightRecorder subview: dispatches ListAgentFlightSessions & SampleMcpFirewall
    let eff = state.apply_action(Action::SelectAgentsSubView(AgentsSubView::FlightRecorder));
    assert_eq!(state.agents_subview, AgentsSubView::FlightRecorder);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ListAgentFlightSessions { .. })
    )));
    assert!(
        eff.iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::SampleMcpFirewall)))
    );
    state.apply_event(CoreEvent::AgentFlightSessionsReady(vec![
        AgentFlightSessionSummary {
            session_id: "flight-001".to_string(),
            pid: 4242,
            harness_id: "codex".to_string(),
            autonomy_flags: vec!["--yolo".to_string()],
            cwd: Some(PathBuf::from("/tmp/repo")),
            started_at: Utc::now(),
            ended_at: None,
            status: "recording".to_string(),
            checkpoint_file_count: 5,
            checkpoint_total_bytes: 16_384,
            total_tokens: 9000,
            estimated_usd: 0.42,
            disk_written_bytes: 32_768,
            outbound_sockets: 2,
            files_mutated: 5,
            summary: "Codex autonomous session".to_string(),
        },
    ]));
    state.apply_event(CoreEvent::McpFirewallReady(Box::new(McpFirewallReport {
        captured_at: Utc::now(),
        inspected_mcp_count: 1,
        telemetry_mode: "proc_fallback".to_string(),
        alerts: vec![McpFirewallAlert {
            alert_id: "fw-1".to_string(),
            server_name: "fetch".to_string(),
            mcp_pid: 5150,
            offending_pid: 5151,
            harness_id: "claude".to_string(),
            violation_kind: McpViolationKind::SensitiveCredentialRead,
            severity: McpAlertSeverity::Critical,
            target: "~/.ssh/id_ed25519".to_string(),
            detail: "Read SSH key outside workspace".to_string(),
            remediation_hint: "Isolate MCP subtree".to_string(),
            telemetry_source: "proc_fd".to_string(),
            detected_at: Utc::now(),
        }],
    })));
    let flight_out = render_to_string(&mut state, 140, 42);
    assert!(flight_out.contains("flight-001"));
    assert!(flight_out.contains("5150"));
    state.apply_action(Action::RewindFlightSession);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RewindAgentFlightSession { session_id, .. })
            if session_id == "flight-001"
    ));
    state.apply_action(Action::Cancel);

    // Proposals subview + VI localization rendering without panic
    state.apply_action(Action::SelectAgentsSubView(AgentsSubView::Proposals));
    state.apply_event(CoreEvent::SignedCleanupProposalReady(Box::new(
        SignedCleanupProposal {
            version: 1,
            proposal_hash: "deadbeef".to_string(),
            uri: "broomie://plan/deadbeef".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now(),
            source_tool: "clean_propose".to_string(),
            summary: "Safe quick clean proposal".to_string(),
            deletion_mode: DeletionMode::Trash,
            plan: CleanupPlan {
                version: 1,
                created_at: Utc::now(),
                profile: broomie_core::ScanProfile::Quick,
                deletion_mode: DeletionMode::Trash,
                items: Vec::new(),
                total_bytes: 4096,
                selected_bytes: 4096,
                plan_sha256: "00".repeat(32),
            },
            signature_mac_hex: "11".repeat(32),
            signature_kind: "blake3_keyed_device".to_string(),
            signing_hint: None,
        },
    )));
    let prop_en = render_to_string(&mut state, 140, 42);
    assert!(prop_en.contains("broomie://plan/deadbeef"));
    state.language = Language::Vi;
    let _prop_vi = render_to_string(&mut state, 140, 42);

    // JunkRadar subview preserved cleanly
    let radar_eff = state.apply_action(Action::SelectAgentsSubView(AgentsSubView::JunkRadar));
    assert_eq!(state.agents_subview, AgentsSubView::JunkRadar);
    assert!(radar_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::BuildCausalForensicsGraph { .. })
    )));
}

#[test]
fn settings_includes_system_helper_row_37_and_handles_helper_actions() {
    assert_eq!(SETTINGS_COUNT, 46);
    assert!(
        SettingsGroup::DaemonElevationUpdates
            .setting_ids()
            .contains(&37)
    );

    let mut state = new_state(TabId::SystemSettings);
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.tools_subview = ToolsSubView::Settings;
    state.expand_and_select_setting(37);
    assert!(!state.config.helper_opt_in_enabled);

    let enter_eff = state.apply_action(Action::EnterItem);
    assert!(state.config.helper_opt_in_enabled);
    assert!(state.config_dirty);
    assert!(
        enter_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::GetHelperStatus)))
    );

    state.apply_event(CoreEvent::HelperStatusReady(Box::new(
        HelperServiceStatus {
            opt_in_enabled: true,
            binary_path: Some(PathBuf::from("/usr/local/bin/broomie-helper")),
            socket_endpoint: "/run/user/1000/broomie-helper.sock".to_string(),
            service_name: "broomie-helper.service".to_string(),
            installed: true,
            running: true,
            protocol_version: Some(1),
            ebpf_mode: "UserSpaceFallback".to_string(),
            capabilities: None,
            rendered_service_template: None,
            notes: Vec::new(),
        },
    )));
    let en = render_to_string(&mut state, 120, 48);
    assert!(en.contains("System Helper"));
    assert!(en.contains("UserSpaceFallback"));

    state.language = Language::Vi;
    let vi = render_to_string(&mut state, 120, 48);
    assert!(vi.contains("UserSpaceFallback"));

    state.apply_action(Action::InstallHelperService);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::InstallHelperService)
    ));
}

#[test]
fn space_lens_renders_reflink_reclaimable_badge_and_triggers_dedupe() {
    let mut state = new_state(TabId::Disk);
    state.disk_subview = DiskSubView::Tree;

    let worktree_node = DiskTreeNode {
        name: "target".to_string(),
        path: PathBuf::from("/tmp/repo-wt/target"),
        size_bytes: 512 * 1024 * 1024,
        apparent_bytes: 512 * 1024 * 1024,
        file_count: 120,
        dir_count: 4,
        is_dir: true,
        modified_at: None,
        children: Vec::new(),
    };
    let root_node = DiskTreeNode {
        name: "repo-wt".to_string(),
        path: PathBuf::from("/tmp/repo-wt"),
        size_bytes: 512 * 1024 * 1024,
        apparent_bytes: 512 * 1024 * 1024,
        file_count: 120,
        dir_count: 5,
        is_dir: true,
        modified_at: None,
        children: vec![worktree_node],
    };

    let mut extras = DiskTreeScanExtras {
        reflink_reclaimable_bytes: 256 * 1024 * 1024,
        ..Default::default()
    };
    extras.provenance_by_path.insert(
        PathBuf::from("/tmp/repo-wt/target"),
        NodeProvenanceFlags::REFLINK_RECLAIMABLE,
    );
    state.apply_event(CoreEvent::DiskTreeReady(root_node));
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

    let out = render_to_string(&mut state, 140, 42);
    assert!(out.contains("[Reflink]"));

    let w_key = KeyEvent::new(KeyCode::Char('W'), KeyModifiers::SHIFT);
    assert_eq!(map_key_event(w_key, &state), Action::DedupeWorktreeReflinks);
    state.apply_action(Action::DedupeWorktreeReflinks);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::DeduplicateWorktreeReflinks { .. })
    ));
    let confirm_eff = state.apply_action(Action::Confirm);
    assert!(confirm_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::DeduplicateWorktreeReflinks { dry_run: false, .. })
    )));
}

#[test]
fn junk_radar_renders_causal_forensics_summary_and_remediations() {
    let mut state = new_state(TabId::Agents);
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.agents_subview = AgentsSubView::JunkRadar;
    state.radar_subview = RadarSubView::Writers;

    state.apply_event(CoreEvent::CausalForensicsReady(Box::new(
        CausalForensicsGraph {
            generated_at: Utc::now(),
            window_hours: 24,
            nodes: vec![CausalNode {
                id: "proc:cargo".to_string(),
                kind: CausalNodeKind::Process,
                label: "cargo".to_string(),
                subtitle: None,
                bytes_impact: 1024 * 1024 * 64,
                rate_bytes_per_sec: 1024 * 512,
                pid: Some(777),
                path: Some(PathBuf::from("/tmp/cargo-cache")),
                timestamp: Some(Utc::now()),
            }],
            edges: vec![CausalEdge {
                from_id: "proc:cargo".to_string(),
                to_id: "dir:/tmp/cargo-cache".to_string(),
                kind: CausalEdgeKind::WroteTo,
                weight_bytes: 1024 * 1024 * 64,
                confidence: 0.92,
                label: "wrote 64 MiB".to_string(),
            }],
            spikes: vec![CausalSpikeAttribution {
                spike_id: "spike-1".to_string(),
                bucket_start: Utc::now(),
                bucket_end: Utc::now(),
                spike_bytes: 1024 * 1024 * 64,
                network_rx_bytes_per_sec: 0,
                primary_cause_node_id: Some("proc:cargo".to_string()),
                target_node_id: Some("dir:/tmp/cargo-cache".to_string()),
                explanation: "cargo spiked /tmp/cargo-cache by 64 MiB".to_string(),
                confidence: 0.92,
                remediations: vec![ForensicsRemediationAction::CleanCachePath {
                    path: PathBuf::from("/tmp/cargo-cache"),
                    estimated_bytes: 1024 * 1024 * 64,
                    label: "Cargo Cache".to_string(),
                }],
            }],
            total_attributed_growth_bytes: 1024 * 1024 * 64,
        },
    )));

    let en = render_to_string(&mut state, 150, 42);
    assert!(en.contains("Causal Forensics"));
    assert!(en.contains("cargo spiked"));

    state.language = Language::Vi;
    let vi = render_to_string(&mut state, 150, 42);
    assert!(vi.contains("cargo spiked"));

    // Even if cleaner_deletion_mode is Permanent, CleanCachePath MUST force DeletionMode::Trash
    state.cleaner_deletion_mode = DeletionMode::Permanent;
    let rem_eff = state.apply_action(Action::RemediateCausalSpike);
    assert!(rem_eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanExplicitItems {
            mode: DeletionMode::Trash,
            ..
        })
    ));
    let confirm_cache_eff = state.apply_action(Action::Confirm);
    assert!(confirm_cache_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectActiveCleanBlockers { .. })
    )));
    state.apply_event(CoreEvent::ActiveCleanBlockers(
        broomie_core::ActiveCleanBlockersReport::default(),
    ));
    assert!(matches!(
        state.locksmith_retry_command.take(),
        Some(CoreCommand::CleanItems {
            mode: DeletionMode::Trash,
            ..
        })
    ));

    // PruneWorktree remediation MUST trash/remove worktree via CleanItems { mode: Trash } (never DeduplicateWorktreeReflinks)
    state.apply_event(CoreEvent::CausalForensicsReady(Box::new(
        CausalForensicsGraph {
            generated_at: Utc::now(),
            window_hours: 24,
            nodes: Vec::new(),
            edges: Vec::new(),
            spikes: vec![CausalSpikeAttribution {
                spike_id: "spike-wt".to_string(),
                bucket_start: Utc::now(),
                bucket_end: Utc::now(),
                spike_bytes: 1024 * 1024 * 32,
                network_rx_bytes_per_sec: 0,
                primary_cause_node_id: None,
                target_node_id: None,
                explanation: "stale agent worktree grew 32 MiB".to_string(),
                confidence: 0.88,
                remediations: vec![ForensicsRemediationAction::PruneWorktree {
                    worktree_path: PathBuf::from("/tmp/repo-wt-stale"),
                    branch: Some("agent/stale".to_string()),
                    label: "Prune stale worktree".to_string(),
                }],
            }],
            total_attributed_growth_bytes: 1024 * 1024 * 32,
        },
    )));
    let wt_eff = state.apply_action(Action::RemediateCausalSpike);
    assert!(wt_eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanExplicitItems {
            mode: DeletionMode::Trash,
            items,
        }) if items.len() == 1
            && items[0].cleaner_id == "git_worktree"
            && items[0].path.as_path() == std::path::Path::new("/tmp/repo-wt-stale")
    ));
    let confirm_wt_eff = state.apply_action(Action::Confirm);
    assert!(confirm_wt_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectActiveCleanBlockers { items })
            if items.len() == 1 && items[0].path.as_path() == std::path::Path::new("/tmp/repo-wt-stale")
    )));
    state.apply_event(CoreEvent::ActiveCleanBlockers(
        broomie_core::ActiveCleanBlockersReport::default(),
    ));
    assert!(matches!(
        state.locksmith_retry_command.take(),
        Some(CoreCommand::CleanItems {
            mode: DeletionMode::Trash,
            items,
            ..
        }) if items.len() == 1 && items[0].path.as_path() == std::path::Path::new("/tmp/repo-wt-stale")
    ));
}
