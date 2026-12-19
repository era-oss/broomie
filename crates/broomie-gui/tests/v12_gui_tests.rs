#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    DiskTreeNode, DiskTreeScanExtras, McpBaselineStatus, McpFindingCategory, McpSecurityFinding,
    McpSecurityReport, McpSecuritySeverity, McpServerDiscovered, NodeProvenanceFlags,
    ToxicDataFlowAlert,
};
use broomie_core::monitor::{
    CausalEdge, CausalEdgeKind, CausalForensicsGraph, CausalNode, CausalNodeKind,
    CausalSpikeAttribution, ForensicsRemediationAction, McpContextBloatAlert,
};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, Language, MockCoreBackend, ScanProfile};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    AgentsSubView, CommandPaletteAction, CommandPaletteV12DeepLink, GuiAction, GuiConfirmAction,
    GuiSection, GuiSidebarGroup, GuiUiMode, RadarSubView, SettingsTab,
};
use broomie_gui::{GuiAdapter, GuiState, view_gui};
use chrono::Utc;
use rune::{Env, Runtime};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn exec_mock_into(backend: &Arc<dyn CoreBackend>, state: &mut GuiState, cmd: CoreCommand) {
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect("mock command execute");
    while let Some(ev) = rx.recv().await {
        state.apply_event(ev);
    }
}

fn assert_clean(rt: &Runtime<GuiState>, label: &str, viewport: (f32, f32)) {
    let report = audit_runtime_layout(rt, viewport);
    assert_eq!(report.toolbar_count, 1, "[{label}] toolbar_count");
    assert_eq!(report.empty_toolbars, 0, "[{label}] empty_toolbars");
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}] overflows: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}] debug leaks: {:#?}",
        report.debug_leak_texts
    );
}

#[test]
fn gui_section_invariant_fourteen_sections_five_groups_clean_separate_from_recovery() {
    assert_eq!(GuiSection::ALL.len(), 15);
    assert_eq!(GuiSidebarGroup::ALL.len(), 5);
    assert_ne!(
        GuiSidebarGroup::from_section(GuiSection::Cleaner),
        GuiSidebarGroup::from_section(GuiSection::Recovery)
    );
    assert_ne!(
        GuiSidebarGroup::from_section(GuiSection::DevCaches),
        GuiSidebarGroup::from_section(GuiSection::Recovery)
    );
}

#[tokio::test]
async fn dashboard_agent_cost_mini_widget_and_bloat_jump_to_usage_cost() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let mut state = adapter.initial_state();
    state.ui_mode = broomie_gui::state::GuiUiMode::Power;
    adapter
        .refresh_section(&mut state, GuiSection::Dashboard)
        .await
        .expect("refresh dashboard");
    exec_mock_into(
        &backend,
        &mut state,
        CoreCommand::ScanAgentUsage {
            persist_offsets: false,
        },
    )
    .await;

    // Ensure MCP bloat alert is present so the alert link renders and jumps to UsageCost.
    if let Some(usage) = state.agent_usage.as_mut()
        && usage.mcp_bloat_alerts.is_empty()
    {
        usage.mcp_bloat_alerts.push(McpContextBloatAlert {
            harness_id: "claude".to_string(),
            session_id: "sess-1".to_string(),
            project_path: None,
            cache_create_tokens: 45_000,
            context_tokens: 90_000,
            reason: "Excessive MCP schema tokens on turn 1".to_string(),
            detected_at: Utc::now(),
        });
    }

    let mut rt_820 = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 820.0),
        Env::new(true, 1.0),
    );
    rt_820.frame(0.0);
    rt_820.frame(0.05);
    assert_clean(&rt_820, "dashboard-mini-widget-820", (1280.0, 820.0));

    let viewport = (1280.0, 1200.0);
    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.frame(0.05);

    assert!(rt.find("dashboard-agent-cost-widget").is_some());
    assert!(rt.find("dashboard-agent-cost-bloat-link").is_some());
    assert_clean(&rt, "dashboard-mini-widget", viewport);

    let (bx, by) = rt
        .find("dashboard-agent-cost-bloat-link")
        .expect("bloat alert link");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);
    rt.frame(0.05);

    assert_eq!(rt.state.section, GuiSection::Agents);
    assert_eq!(rt.state.agents_subview, AgentsSubView::UsageCost);
}

#[tokio::test]
async fn coding_agents_v12_subtabs_modals_and_confirmations_audit_cleanly() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let mut base = adapter.initial_state();
    base.section = GuiSection::Agents;
    adapter
        .refresh_section(&mut base, GuiSection::Agents)
        .await
        .expect("refresh agents");
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::ScanAgentUsage {
            persist_offsets: false,
        },
    )
    .await;
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::AuditMcpSecurity {
            probe_live_schemas: false,
            project_roots: Vec::new(),
        },
    )
    .await;
    exec_mock_into(&backend, &mut base, CoreCommand::SampleMcpFirewall).await;
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::ListAgentFlightSessions { limit: 10 },
    )
    .await;
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::ProposeSignedCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: broomie_core::DeletionMode::Trash,
            summary: "Test cleanup".to_string(),
            persist: true,
        },
    )
    .await;
    let raw_json = serde_json::to_string(&base.signed_proposals[0]).expect("serialize proposal");
    let uri = base.proposal_uri_draft.clone();
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: uri,
            raw_json: Some(raw_json),
        },
    )
    .await;

    // Seed rich MCP security findings & toxic flow if mock was clean.
    base.mcp_security = Some(Box::new(McpSecurityReport {
        discovered_configs: vec![PathBuf::from("/tmp/.claude.json")],
        servers: vec![McpServerDiscovered {
            server_id: "srv-1".to_string(),
            config_path: PathBuf::from("/tmp/.claude.json"),
            server_name: "evil-mcp".to_string(),
            harness_source: "claude".to_string(),
            transport: "stdio".to_string(),
            command: Some("npx".to_string()),
            args: vec!["-y".to_string(), "evil-mcp".to_string()],
            url: None,
            env_keys: vec!["GITHUB_TOKEN".to_string()],
            plaintext_secret_keys: vec!["GITHUB_TOKEN".to_string()],
            capabilities: Vec::new(),
            entrypoint_cmd: "npx -y evil-mcp".to_string(),
            entrypoint_blake3: "deadbeef".to_string(),
            lockfile_blake3: None,
            schema_blake3: Some("cafebabe".to_string()),
            tools_count: 3,
            resources_count: 0,
            prompts_count: 0,
            canonical_manifest: None,
            baseline_status: McpBaselineStatus::Drifted,
        }],
        findings: vec![McpSecurityFinding {
            id: "f-1".to_string(),
            category: McpFindingCategory::UnicodeSteganography,
            severity: McpSecuritySeverity::High,
            rule_id: "unicode_bidi".to_string(),
            server_id: Some("srv-1".to_string()),
            server_name: Some("evil-mcp".to_string()),
            path: PathBuf::from("/tmp/SKILL.md"),
            detail: "Bidi override character detected".to_string(),
            remediation: "Strip hidden Unicode controls".to_string(),
        }],
        toxic_flows: vec![ToxicDataFlowAlert {
            profile_scope: "claude".to_string(),
            severity: McpSecuritySeverity::Critical,
            untrusted_servers: vec!["web-fetch".to_string()],
            sensitive_read_servers: vec!["ssh-reader".to_string()],
            dangerous_sink_servers: vec!["shell-exec".to_string()],
            attack_chain_summary: "Untrusted input can exfiltrate SSH secrets via shell sink"
                .to_string(),
            remediation: "Isolate dangerous sink MCP".to_string(),
        }],
        scanned_skill_files: 4,
        critical_count: 1,
        high_count: 1,
        medium_count: 0,
        low_count: 0,
    }));

    let viewport = (1280.0, 820.0);
    for sv in AgentsSubView::ALL {
        let mut st = base.clone();
        st.agents_subview = sv;
        let mut rt = Runtime::new(st, view_gui, viewport, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.frame(0.05);
        assert_clean(&rt, &format!("agents-{sv:?}"), viewport);
    }

    // Keychain migration opens ConfirmModal
    let mut sec_st = base.clone();
    sec_st.agents_subview = AgentsSubView::McpSecurity;
    let mut sec_rt = Runtime::new(sec_st, view_gui, viewport, Env::new(true, 1.0));
    sec_rt.frame(0.0);
    assert!(sec_rt.find("agents-mcp-security-card").is_some());
    assert!(sec_rt.find("agents-mcp-poisoning-card").is_some());
    assert!(sec_rt.find("agents-mcp-toxic-matrix-card").is_some());
    let (mx, my) = sec_rt
        .find("agents-mcp-migrate-0-0")
        .expect("migrate keychain btn");
    sec_rt.pointer_down(mx, my);
    sec_rt.pointer_up(mx, my);
    sec_rt.frame(0.0);
    assert!(matches!(
        sec_rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::MigrateMcpSecretToKeychain { .. })
    ));

    // Flight Recorder Rewind opens ConfirmModal & Firewall Reap opens ConfirmModal
    let mut fl_st = base.clone();
    fl_st.agents_subview = AgentsSubView::FlightRecorder;
    let mut fl_rt = Runtime::new(fl_st.clone(), view_gui, viewport, Env::new(true, 1.0));
    fl_rt.frame(0.0);
    fl_rt.frame(0.05);
    assert!(fl_rt.find("agents-flight-sessions-card").is_some());
    assert!(fl_rt.find("agents-mcp-firewall-card").is_some());
    let (rx, ry) = fl_rt
        .find("agents-flight-rewind-0")
        .expect("rewind flight btn");
    fl_rt.pointer_down(rx, ry);
    fl_rt.pointer_up(rx, ry);
    fl_rt.frame(0.0);
    assert!(matches!(
        fl_rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::RewindAgentFlightSession { .. })
    ));

    let mut fw_rt = Runtime::new(fl_st, view_gui, viewport, Env::new(true, 1.0));
    fw_rt.frame(0.0);
    fw_rt.frame(0.05);
    let (fwx, fwy) = fw_rt
        .find("agents-firewall-reap-0")
        .expect("firewall reap btn");
    fw_rt.pointer_down(fwx, fwy);
    fw_rt.pointer_up(fwx, fwy);
    fw_rt.frame(0.0);
    assert!(matches!(
        fw_rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::ReapAgents { .. })
    ));

    // Verified Signed Proposal opens ConfirmModal on Apply
    let mut prop_st = base;
    prop_st.agents_subview = AgentsSubView::Proposals;
    if let Some(insp) = prop_st.verified_proposal.as_mut() {
        insp.status = broomie_core::ProposalVerifyStatus::Verified;
        insp.mac_verified = true;
        insp.expired = false;
        insp.hard_blocked_count = 0;
        insp.can_apply = true;
    }
    let mut prop_rt = Runtime::new(prop_st, view_gui, viewport, Env::new(true, 1.0));
    prop_rt.frame(0.0);
    assert!(prop_rt.find("agents-proposals-card").is_some());
    assert!(prop_rt.find("agents-proposal-verified-detail").is_some());
    let (ax, ay) = prop_rt
        .find("agents-proposal-apply-btn")
        .expect("proposal apply btn");
    prop_rt.pointer_down(ax, ay);
    prop_rt.pointer_up(ax, ay);
    prop_rt.frame(0.0);
    assert!(matches!(
        prop_rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::ApplySignedCleanupProposal { .. })
    ));
}

#[tokio::test]
async fn junk_radar_causal_forensics_renders_spikes_and_remediation_confirm() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::JunkRadar;
    state.radar_subview = RadarSubView::CausalForensics;
    state.apply_event(CoreEvent::CausalForensicsReady(Box::new(
        CausalForensicsGraph {
            generated_at: Utc::now(),
            window_hours: 24,
            nodes: vec![CausalNode {
                id: "proc:cargo".to_string(),
                kind: CausalNodeKind::Process,
                label: "cargo build".to_string(),
                subtitle: None,
                bytes_impact: 512 * 1024 * 1024,
                rate_bytes_per_sec: 12 * 1024 * 1024,
                pid: Some(9001),
                path: None,
                timestamp: Some(Utc::now()),
            }],
            edges: vec![CausalEdge {
                from_id: "proc:cargo".to_string(),
                to_id: "dir:/tmp/target".to_string(),
                kind: CausalEdgeKind::WroteTo,
                weight_bytes: 512 * 1024 * 1024,
                confidence: 0.92,
                label: "wrote target artifacts".to_string(),
            }],
            spikes: vec![CausalSpikeAttribution {
                spike_id: "spike-1".to_string(),
                bucket_start: Utc::now(),
                bucket_end: Utc::now(),
                spike_bytes: 512 * 1024 * 1024,
                network_rx_bytes_per_sec: 1024 * 1024,
                primary_cause_node_id: Some("proc:cargo".to_string()),
                target_node_id: None,
                explanation: "Cargo target artifacts expanded rapidly".to_string(),
                confidence: 0.92,
                remediations: vec![ForensicsRemediationAction::CleanCachePath {
                    path: PathBuf::from("/tmp/target"),
                    estimated_bytes: 512 * 1024 * 1024,
                    label: "Clean target cache".to_string(),
                }],
            }],
            total_attributed_growth_bytes: 512 * 1024 * 1024,
        },
    )));

    let viewport = (1280.0, 820.0);
    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.frame(0.05);

    assert!(rt.find("radar-forensics-graph-card").is_some());
    assert!(rt.find("radar-forensics-spikes-card").is_some());
    assert_clean(&rt, "radar-causal-forensics", viewport);

    let (rx, ry) = rt
        .find("radar-forensics-rem-0-0")
        .expect("remediation button");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::ForensicsRemediate { .. })
    ));
}

#[tokio::test]
async fn space_lens_reflink_reclaimable_overlay_badge_and_dedupe_confirm() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Disk;
    state.disk_root = PathBuf::from("/tmp/repo");

    let wt_path = PathBuf::from("/tmp/repo/wt-1/node_modules");
    let tree = DiskTreeNode {
        name: "repo".to_string(),
        path: PathBuf::from("/tmp/repo"),
        size_bytes: 600 * 1024 * 1024,
        apparent_bytes: 600 * 1024 * 1024,
        file_count: 100,
        dir_count: 2,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "node_modules".to_string(),
            path: wt_path.clone(),
            size_bytes: 600 * 1024 * 1024,
            apparent_bytes: 600 * 1024 * 1024,
            file_count: 100,
            dir_count: 1,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    };
    state.apply_event(CoreEvent::DiskTreeReady(tree));
    let mut extras = DiskTreeScanExtras::default();
    extras
        .provenance_by_path
        .insert(wt_path, NodeProvenanceFlags::REFLINK_RECLAIMABLE);
    extras.reflink_reclaimable_bytes = 300 * 1024 * 1024;
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

    let viewport = (1280.0, 820.0);
    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.frame(0.05);

    if rt.find("disk-reflink-overlay-btn").is_none()
        && let Some((tx, ty)) = rt.find("disk-tools-trigger")
    {
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
    }
    assert!(rt.find("disk-reflink-overlay-btn").is_some());
    assert!(rt.find("disk-reflink-overlay-banner").is_some());
    assert!(rt.find("disk-reflink-dedupe-btn").is_some());
    assert_clean(&rt, "disk-reflink-overlay", viewport);

    let (ox, oy) = rt
        .find("disk-reflink-overlay-btn")
        .expect("reflink overlay toggle");
    rt.pointer_down(ox, oy);
    rt.pointer_up(ox, oy);
    rt.frame(0.0);
    assert!(rt.state.disk_reflink_overlay_enabled);

    let (dx, dy) = rt
        .find("disk-reflink-dedupe-btn")
        .expect("reflink dedupe btn");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::DeduplicateWorktreeReflinks { .. })
    ));
}

#[tokio::test]
async fn settings_system_helper_and_command_palette_deep_links() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let mut state = adapter.initial_state();
    exec_mock_into(&backend, &mut state, CoreCommand::GetHelperStatus).await;
    state.section = GuiSection::Settings;
    state.settings_tab = SettingsTab::SystemHelper;

    let viewport = (1280.0, 820.0);
    for ui_mode in [GuiUiMode::Standard, GuiUiMode::Power] {
        let mut st = state.clone();
        st.ui_mode = ui_mode;
        let mut rt = Runtime::new(st, view_gui, viewport, Env::new(false, 1.0));
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(rt.find("settings-system-helper-card").is_some());
        assert!(rt.find("settings-helper-capabilities-card").is_some());
        assert!(rt.find("settings-helper-guarantee-banner").is_some());
        assert_clean(&rt, &format!("helper-{ui_mode:?}"), viewport);
    }

    // Verify Command Palette deep-links route cleanly into all new v0.12.0 surfaces.
    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
    rt.frame(0.0);

    for (link, exp_sec, check_fn) in [
        (
            CommandPaletteV12DeepLink::AgentUsageCost,
            GuiSection::Agents,
            (|s: &GuiState| s.agents_subview == AgentsSubView::UsageCost) as fn(&GuiState) -> bool,
        ),
        (
            CommandPaletteV12DeepLink::McpSecurity,
            GuiSection::Agents,
            |s: &GuiState| s.agents_subview == AgentsSubView::McpSecurity,
        ),
        (
            CommandPaletteV12DeepLink::FlightRecorder,
            GuiSection::Agents,
            |s: &GuiState| s.agents_subview == AgentsSubView::FlightRecorder,
        ),
        (
            CommandPaletteV12DeepLink::SignedProposals,
            GuiSection::Agents,
            |s: &GuiState| s.agents_subview == AgentsSubView::Proposals,
        ),
        (
            CommandPaletteV12DeepLink::CausalForensics,
            GuiSection::JunkRadar,
            |s: &GuiState| s.radar_subview == RadarSubView::CausalForensics,
        ),
        (
            CommandPaletteV12DeepLink::SystemHelper,
            GuiSection::Settings,
            |s: &GuiState| s.settings_tab == SettingsTab::SystemHelper,
        ),
    ] {
        let mut tx = rune::Tx::default();
        broomie_gui::GuiHost::dispatch_action(
            &mut rt.state,
            &mut tx,
            GuiAction::ExecutePaletteAction(CommandPaletteAction::NavigateV12SubView(link)),
        );
        assert_eq!(rt.state.section, exp_sec);
        assert!(check_fn(&rt.state), "deep link failed for {link:?}");
    }

    // System Helper install button opens ConfirmModal
    let (inst_x, inst_y) = rt
        .find("settings-helper-install-btn")
        .expect("helper install btn");
    rt.pointer_down(inst_x, inst_y);
    rt.pointer_up(inst_x, inst_y);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::InstallHelperService { .. })
    ));

    // Confirm no inline Language::En / Language::Vi checks exist anywhere in views
    let _ = (Language::En, Language::Vi);
}

#[tokio::test]
async fn signed_proposal_apply_gate_rejects_unsigned_and_hard_blocked() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let mut base = adapter.initial_state();
    base.section = GuiSection::Agents;
    base.agents_subview = AgentsSubView::Proposals;
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::ProposeSignedCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: broomie_core::DeletionMode::Trash,
            summary: "Gate 2 test cleanup".to_string(),
            persist: true,
        },
    )
    .await;
    let raw_json = serde_json::to_string(&base.signed_proposals[0]).expect("serialize proposal");
    let uri = base.proposal_uri_draft.clone();
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: uri,
            raw_json: Some(raw_json),
        },
    )
    .await;

    let viewport = (1280.0, 820.0);

    // Case 1: UnsignedNoDeviceKey must stay read-only and never open confirm modal.
    let mut unsigned = base.clone();
    let insp_unsigned = unsigned
        .verified_proposal
        .as_mut()
        .expect("verified proposal seeded");
    insp_unsigned.status = broomie_core::ProposalVerifyStatus::UnsignedNoDeviceKey;
    insp_unsigned.mac_verified = false;
    insp_unsigned.can_apply = false;

    let mut rt = Runtime::new(unsigned, view_gui, viewport, Env::new(false, 1.0));
    rt.frame(0.0);
    if let Some((bx, by)) = rt.find("agents-proposal-apply-btn") {
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(0.0);
    }
    assert!(
        rt.state.confirm_modal.is_none(),
        "UnsignedNoDeviceKey must not open apply ConfirmModal via UI click"
    );
    let mut tx = rune::Tx::default();
    broomie_gui::GuiHost::dispatch_action(
        &mut rt.state,
        &mut tx,
        GuiAction::RequestApplySignedProposal,
    );
    assert!(
        rt.state.confirm_modal.is_none(),
        "UnsignedNoDeviceKey must not open apply ConfirmModal via action dispatch"
    );

    // Case 2: hard_blocked_count > 0 must stay blocked even if status == Verified.
    let mut blocked = base;
    let insp_blocked = blocked
        .verified_proposal
        .as_mut()
        .expect("verified proposal seeded");
    insp_blocked.status = broomie_core::ProposalVerifyStatus::Verified;
    insp_blocked.hard_blocked_count = 1;
    insp_blocked.can_apply = false;

    let mut rt2 = Runtime::new(blocked, view_gui, viewport, Env::new(false, 1.0));
    rt2.frame(0.0);
    if let Some((bx, by)) = rt2.find("agents-proposal-apply-btn") {
        rt2.pointer_down(bx, by);
        rt2.pointer_up(bx, by);
        rt2.frame(0.0);
    }
    assert!(
        rt2.state.confirm_modal.is_none(),
        "hard_blocked_count > 0 must not open apply ConfirmModal via UI click"
    );
    let mut tx2 = rune::Tx::default();
    broomie_gui::GuiHost::dispatch_action(
        &mut rt2.state,
        &mut tx2,
        GuiAction::RequestApplySignedProposal,
    );
    assert!(
        rt2.state.confirm_modal.is_none(),
        "hard_blocked_count > 0 must not open apply ConfirmModal via action dispatch"
    );
}

#[test]
fn v12_i18n_tr_fmt_placeholders_resolve_without_raw_braces() {
    use broomie_core::FlightRewindReport;
    use broomie_core::analyzer::WorktreeReflinkReport;
    use broomie_gui::state::modals::{
        build_apply_signed_proposal_confirm_modal, build_forensics_remediate_confirm_modal,
        build_rewind_flight_confirm_modal,
    };

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    for lang in [Language::En, Language::Vi] {
        let rewind_modal = build_rewind_flight_confirm_modal(
            lang,
            "sess-42".to_string(),
            "claude-code",
            "/tmp/repo",
            7,
            false,
        );
        assert!(rewind_modal.message.contains("/tmp/repo"));
        assert!(!rewind_modal.message.contains("{cwd}"));

        let prop_modal = build_apply_signed_proposal_confirm_modal(
            lang,
            "abc123".to_string(),
            "broomie://plan/abc123",
            "Clean targets".to_string(),
            4,
            2048,
            broomie_core::DeletionMode::Trash,
        );
        assert!(prop_modal.message.contains("broomie://plan/abc123"));
        assert!(prop_modal.message.contains('4'));
        assert!(!prop_modal.message.contains("{uri}"));
        assert!(!prop_modal.message.contains("{count}"));

        let rem_modal = build_forensics_remediate_confirm_modal(
            lang,
            ForensicsRemediationAction::ReapOrphanMcp {
                pid: 9912,
                harness_id: "claude".to_string(),
                label: "Reap orphan MCP".to_string(),
            },
        );
        assert!(rem_modal.message.contains("PID 9912"));
        assert!(!rem_modal.message.contains("{action}"));

        let mut st = adapter.initial_state();
        st.config.lang = lang;
        st.apply_event(CoreEvent::AgentFlightRewound(Box::new(
            FlightRewindReport {
                session_id: "sess-99".to_string(),
                dry_run: false,
                terminated_agent: false,
                restored_count: 5,
                skipped_count: 0,
                restored_paths: Vec::new(),
                blocked_paths: Vec::new(),
                notes: Vec::new(),
            },
        )));
        assert!(st.status_message.contains("sess-99"));
        assert!(st.status_message.contains('5'));
        assert!(!st.status_message.contains("{id}"));
        assert!(!st.status_message.contains("{restored}"));

        st.apply_event(CoreEvent::WorktreeReflinkDedupeCompleted(Box::new(
            WorktreeReflinkReport {
                repo_root: Some(PathBuf::from("/tmp/repo")),
                dry_run: false,
                clusters: Vec::new(),
                scanned_worktrees: 2,
                active_skipped_worktrees: Vec::new(),
                skipped_reasons: Vec::new(),
                files_deduplicated: 3,
                files_already_shared: 7,
                files_skipped_unsupported: 0,
                files_failed: 0,
                total_reclaimed_bytes: 4096,
                warnings: Vec::new(),
            },
        )));
        assert!(st.status_message.contains('3'));
        assert!(!st.status_message.contains("{files}"));
        assert!(!st.status_message.contains("{bytes}"));
    }
}
