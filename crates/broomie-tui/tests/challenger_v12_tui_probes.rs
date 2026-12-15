#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::analyzer::{
    McpBaselineStatus, McpCapabilityTag, McpSecurityReport, McpServerDiscovered,
};
use broomie_core::monitor::{
    CausalForensicsGraph, CausalSpikeAttribution, ForensicsRemediationAction, McpAlertSeverity,
    McpFirewallAlert, McpFirewallReport, McpViolationKind,
};
use broomie_core::{
    AgentFlightSessionSummary, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    Language, MockCoreBackend, ScanProfile, SignedCleanupProposal,
};
use broomie_tui::app::SETTINGS_COUNT;
use broomie_tui::{
    Action, AgentsSubView, AppState, ConfirmAction, TabId, TuiEffect, map_key_event, render_app,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn render_text(state: &mut AppState, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| render_app(frame, state)).unwrap();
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

fn new_state(tab: TabId) -> AppState {
    let mock = MockCoreBackend::new();
    AppState::new(mock.profile(), mock.config(), mock.paths(), Some(tab))
}

#[test]
fn challenger_tui_settings_count_38_and_en_vi_render_sanity() {
    assert_eq!(SETTINGS_COUNT, 48);

    let mut state = new_state(TabId::Agents);
    state.config.ui_mode = broomie_core::UiMode::Power;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for sv in [
            AgentsSubView::Agents,
            AgentsSubView::UsageCost,
            AgentsSubView::McpSecurity,
            AgentsSubView::FlightRecorder,
            AgentsSubView::Proposals,
        ] {
            state.apply_action(Action::SelectAgentsSubView(sv));
            let rendered = render_text(&mut state, 140, 42);
            assert!(!rendered.trim().is_empty());
        }
        state.apply_action(Action::SelectTab(TabId::JunkRadar));
        let rendered = render_text(&mut state, 140, 42);
        assert!(!rendered.trim().is_empty());
    }
}

#[test]
fn challenger_tui_confirm_modal_gates_rewind_isolate_helper_dedupe_proposal_and_keychain_migrate() {
    let mut state = new_state(TabId::Agents);

    // Seed FlightRecorder + Firewall + MCP Secret + Proposal
    state.apply_event(CoreEvent::AgentFlightSessionsReady(vec![
        AgentFlightSessionSummary {
            session_id: "fl-1".into(),
            pid: 4242,
            harness_id: "claude".into(),
            autonomy_flags: vec!["--yolo".into()],
            cwd: Some(PathBuf::from("/tmp/repo")),
            started_at: Utc::now(),
            ended_at: None,
            status: "recording".into(),
            checkpoint_file_count: 1,
            checkpoint_total_bytes: 100,
            total_tokens: 100,
            estimated_usd: 0.01,
            disk_written_bytes: 0,
            outbound_sockets: 0,
            files_mutated: 0,
            summary: "test".into(),
        },
    ]));
    state.apply_event(CoreEvent::McpFirewallReady(Box::new(McpFirewallReport {
        captured_at: Utc::now(),
        inspected_mcp_count: 1,
        telemetry_mode: "proc_fd".into(),
        alerts: vec![McpFirewallAlert {
            alert_id: "fw-1".into(),
            server_name: "fetch".into(),
            mcp_pid: 5150,
            offending_pid: 5150,
            harness_id: "claude".into(),
            violation_kind: McpViolationKind::SensitiveCredentialRead,
            severity: McpAlertSeverity::Critical,
            target: "~/.ssh/id_rsa".into(),
            detail: "Read SSH key".into(),
            remediation_hint: "Isolate".into(),
            telemetry_source: "proc_fd".into(),
            detected_at: Utc::now(),
        }],
    })));
    state.apply_event(CoreEvent::McpSecurityAuditReady(Box::new(
        McpSecurityReport {
            discovered_configs: vec![PathBuf::from("/tmp/.cursor/mcp.json")],
            servers: vec![McpServerDiscovered {
                server_id: "srv-1".into(),
                config_path: PathBuf::from("/tmp/.cursor/mcp.json"),
                server_name: "fetch".into(),
                harness_source: "cursor".into(),
                transport: "stdio".into(),
                command: Some("npx".into()),
                args: vec!["-y".into(), "mcp-fetch".into()],
                url: None,
                env_keys: vec!["GITHUB_TOKEN".into()],
                plaintext_secret_keys: vec!["GITHUB_TOKEN".into()],
                capabilities: vec![McpCapabilityTag::UntrustedInput],
                entrypoint_cmd: "npx -y mcp-fetch".into(),
                entrypoint_blake3: "aa".repeat(16),
                lockfile_blake3: None,
                schema_blake3: None,
                tools_count: 0,
                resources_count: 0,
                prompts_count: 0,
                canonical_manifest: None,
                baseline_status: McpBaselineStatus::Unpinned,
            }],
            findings: Vec::new(),
            toxic_flows: Vec::new(),
            scanned_skill_files: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
        },
    )));
    state.apply_event(CoreEvent::SignedCleanupProposalReady(Box::new(
        SignedCleanupProposal {
            version: 1,
            proposal_hash: "aa".repeat(32),
            uri: format!("broomie://plan/{}", "aa".repeat(32)),
            created_at: Utc::now(),
            expires_at: Utc::now(),
            source_tool: "test".into(),
            summary: "test".into(),
            deletion_mode: DeletionMode::Trash,
            plan: CleanupPlan {
                version: 1,
                created_at: Utc::now(),
                profile: ScanProfile::Quick,
                deletion_mode: DeletionMode::Trash,
                items: Vec::new(),
                total_bytes: 0,
                selected_bytes: 0,
                plan_sha256: "bb".repeat(32),
            },
            signature_mac_hex: "cc".repeat(32),
            signature_kind: "blake3_keyed_device".into(),
            signing_hint: None,
        },
    )));

    // 1. Rewind
    state.confirm_modal = None;
    let eff = state.apply_action(Action::RewindFlightSession);
    assert!(eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RewindAgentFlightSession { .. })
    ));

    // 2. Isolate MCP subtree
    state.confirm_modal = None;
    let eff = state.apply_action(Action::IsolateMcpSubtree);
    assert!(eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::IsolateMcpFirewallSubtree { .. })
    ));

    // 3. Helper install
    state.confirm_modal = None;
    let eff = state.apply_action(Action::InstallHelperService);
    assert!(eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::InstallHelperService)
    ));

    // 4. Worktree dedupe
    state.confirm_modal = None;
    let eff = state.apply_action(Action::DedupeWorktreeReflinks);
    assert!(eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::DeduplicateWorktreeReflinks { .. })
    ));

    // 5. Proposal apply
    state.confirm_modal = None;
    let eff = state.apply_action(Action::ApplySignedProposal);
    assert!(eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplySignedCleanupProposal { .. })
    ));

    // 6. Keychain migrate (`m` in Agents -> McpSecurity): MUST open confirm_modal instead of
    //    immediately dispatching a live config/keychain mutation!
    state.confirm_modal = None;
    state.apply_action(Action::SelectAgentsSubView(AgentsSubView::McpSecurity));
    let m_key = KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE);
    assert_eq!(map_key_event(m_key, &state), Action::MigrateMcpSecret);
    let migrate_eff = state.apply_action(Action::MigrateMcpSecret);
    assert!(
        state.confirm_modal.is_some()
            && !migrate_eff.iter().any(|e| matches!(
                e,
                TuiEffect::DispatchCore(CoreCommand::MigrateMcpSecretToKeychain {
                    dry_run: false,
                    ..
                })
            )),
        "TUI Action::MigrateMcpSecret bypassed confirm_modal and immediately dispatched live keychain/config mutation (effects={migrate_eff:?})"
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::MigrateMcpSecretToKeychain { dry_run: false, .. })
    ));
    let confirm_migrate_eff = state.apply_action(Action::Confirm);
    assert!(confirm_migrate_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::MigrateMcpSecretToKeychain { dry_run: false, .. })
    )));

    // 7. Forensics CleanCachePath & PruneWorktree gate behind CleanExplicitItems with allowed_root.
    for rem in [
        ForensicsRemediationAction::CleanCachePath {
            path: PathBuf::from("/tmp/broomie-cache-test"),
            estimated_bytes: 4096,
            label: "Clean Cache".into(),
        },
        ForensicsRemediationAction::PruneWorktree {
            worktree_path: PathBuf::from("/tmp/repo/.worktrees/wt-1"),
            branch: Some("feat/x".into()),
            label: "Prune Worktree".into(),
        },
    ] {
        state.confirm_modal = None;
        state.apply_event(CoreEvent::CausalForensicsReady(Box::new(
            CausalForensicsGraph {
                generated_at: Utc::now(),
                window_hours: 24,
                nodes: Vec::new(),
                edges: Vec::new(),
                spikes: vec![CausalSpikeAttribution {
                    spike_id: "s1".into(),
                    bucket_start: Utc::now(),
                    bucket_end: Utc::now(),
                    spike_bytes: 4096,
                    network_rx_bytes_per_sec: 0,
                    primary_cause_node_id: None,
                    target_node_id: None,
                    explanation: "spike".into(),
                    confidence: 0.9,
                    remediations: vec![rem],
                }],
                total_attributed_growth_bytes: 4096,
            },
        )));
        let rem_eff = state.apply_action(Action::RemediateCausalSpike);
        assert!(rem_eff.is_empty());
        assert!(matches!(
            state.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::CleanExplicitItems { items, .. })
                if items.len() == 1 && items[0].allowed_root.is_some()
        ));
    }
}
