#![cfg(feature = "rune-ui")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    DiskTreeNode, DiskTreeScanExtras, McpBaselineStatus, McpFindingCategory, McpSecurityFinding,
    McpSecurityReport, McpSecuritySeverity, McpServerDiscovered, NodeProvenanceFlags,
};
use broomie_core::monitor::{
    AgentNode, AgentRole, AgentState, AgentTreeSnapshot, CausalForensicsGraph,
    CausalSpikeAttribution, ForensicsRemediationAction, McpAlertSeverity, McpFirewallAlert,
    McpFirewallReport, McpViolationKind,
};
use broomie_core::{
    AgentFlightSessionSummary, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    Language, MockCoreBackend, ProposalVerifyStatus, ScanProfile, SignedCleanupProposal,
    VerifiedProposalInspection,
};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    AgentsSubView, GuiAction, GuiConfirmAction, GuiSection, GuiSidebarGroup, RadarSubView,
    SettingsTab,
};
use broomie_gui::{GuiAdapter, GuiState, view_gui};
use chrono::{Duration, Utc};
use rune::{Env, Runtime};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn exec_mock_into(backend: &Arc<dyn CoreBackend>, state: &mut GuiState, cmd: CoreCommand) {
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .unwrap();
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

#[tokio::test]
async fn challenger_gui_en_vi_render_sanity_and_all_v12_confirm_modal_gates() {
    assert_eq!(GuiSection::ALL.len(), 14);
    assert_eq!(GuiSidebarGroup::ALL.len(), 5);
    assert_ne!(
        GuiSidebarGroup::from_section(GuiSection::Cleaner),
        GuiSidebarGroup::from_section(GuiSection::Recovery)
    );

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let mut base = adapter.initial_state();

    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::ScanAgentUsage {
            persist_offsets: false,
        },
    )
    .await;
    exec_mock_into(&backend, &mut base, CoreCommand::GetHelperStatus).await;
    exec_mock_into(
        &backend,
        &mut base,
        CoreCommand::BuildCausalForensicsGraph { since_hours: 24 },
    )
    .await;

    base.mcp_security = Some(Box::new(McpSecurityReport {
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
            env_keys: vec!["TOKEN".into()],
            plaintext_secret_keys: vec!["TOKEN".into()],
            capabilities: Vec::new(),
            entrypoint_cmd: "npx -y mcp-fetch".into(),
            entrypoint_blake3: "aa".repeat(16),
            lockfile_blake3: None,
            schema_blake3: Some("bb".repeat(16)),
            tools_count: 1,
            resources_count: 0,
            prompts_count: 0,
            canonical_manifest: None,
            baseline_status: McpBaselineStatus::Drifted,
        }],
        findings: vec![McpSecurityFinding {
            id: "f1".into(),
            category: McpFindingCategory::UnicodeSteganography,
            severity: McpSecuritySeverity::Critical,
            rule_id: "unicode_steganography".into(),
            server_id: Some("srv-1".into()),
            server_name: Some("fetch".into()),
            path: PathBuf::from("/tmp/SKILL.md"),
            detail: "Bidi override".into(),
            remediation: "Strip".into(),
        }],
        toxic_flows: Vec::new(),
        scanned_skill_files: 1,
        critical_count: 1,
        high_count: 0,
        medium_count: 0,
        low_count: 0,
    }));

    base.flight_sessions = vec![AgentFlightSessionSummary {
        session_id: "fl-1".into(),
        pid: 4242,
        harness_id: "claude".into(),
        autonomy_flags: vec!["--dangerously-skip-permissions".into()],
        cwd: Some(PathBuf::from("/tmp/repo")),
        started_at: Utc::now(),
        ended_at: None,
        status: "recording".into(),
        checkpoint_file_count: 3,
        checkpoint_total_bytes: 4096,
        total_tokens: 1000,
        estimated_usd: 0.1,
        disk_written_bytes: 4096,
        outbound_sockets: 1,
        files_mutated: 1,
        summary: "Session".into(),
    }];

    base.apply_event(CoreEvent::McpFirewallReady(Box::new(McpFirewallReport {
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
    base.apply_event(CoreEvent::AgentTick(AgentTreeSnapshot {
        captured_at: Utc::now(),
        roots: vec![AgentNode {
            pid: 5150,
            ppid: Some(1),
            pgid: Some(5150),
            harness_id: "claude".into(),
            name: "fetch".into(),
            role: AgentRole::McpServer,
            state: AgentState::Active,
            reason: "Active".into(),
            cwd: None,
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 0.1,
            memory_bytes: 10_000_000,
            age_secs: 30,
            start_time_secs: 100,
            children: Vec::new(),
        }],
        total_agents: 1,
        active_count: 1,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
    }));

    let valid_proposal = SignedCleanupProposal {
        version: 1,
        proposal_hash: "ab".repeat(32),
        uri: format!("broomie://plan/{}", "ab".repeat(32)),
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(1),
        source_tool: "broomie_propose_cleanup_plan".into(),
        summary: "Test cleanup".into(),
        deletion_mode: DeletionMode::Trash,
        plan: CleanupPlan {
            version: 1,
            created_at: Utc::now(),
            profile: ScanProfile::Quick,
            deletion_mode: DeletionMode::Trash,
            items: Vec::new(),
            total_bytes: 1024,
            selected_bytes: 1024,
            plan_sha256: "cd".repeat(32),
        },
        signature_mac_hex: "ef".repeat(32),
        signature_kind: "blake3_keyed_device".into(),
        signing_hint: None,
    };
    base.signed_proposals = vec![valid_proposal.clone()];
    base.verified_proposal = Some(Box::new(VerifiedProposalInspection {
        proposal: valid_proposal.clone(),
        status: ProposalVerifyStatus::Verified,
        mac_verified: true,
        can_apply: true,
        expired: false,
        hard_blocked_count: 0,
        nested_marker_count: 0,
        item_risks: Vec::new(),
        warnings: Vec::new(),
    }));

    let tree = DiskTreeNode {
        name: "repo".into(),
        path: PathBuf::from("/tmp/repo"),
        size_bytes: 1024,
        apparent_bytes: 1024,
        file_count: 1,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "target".into(),
            path: PathBuf::from("/tmp/repo/target"),
            size_bytes: 1024,
            apparent_bytes: 1024,
            file_count: 1,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    };
    let mut extras = DiskTreeScanExtras::default();
    extras.provenance_by_path.insert(
        PathBuf::from("/tmp/repo/target"),
        NodeProvenanceFlags::REFLINK_RECLAIMABLE,
    );
    extras.reflink_reclaimable_bytes = 1024;
    base.apply_event(CoreEvent::DiskTreeReady(tree));
    base.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

    // Render sanity across EN and VI for all v0.12.0 views.
    let viewport = (1280.0, 860.0);
    for lang in [Language::En, Language::Vi] {
        for sv in AgentsSubView::ALL {
            let mut st = base.clone();
            st.config.lang = lang;
            st.section = GuiSection::Agents;
            st.agents_subview = sv;
            let mut rt = Runtime::new(st, view_gui, viewport, Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);
            assert_clean(&rt, &format!("{lang:?}-agents-{sv:?}"), viewport);
        }
        for (label, sec, setup) in [
            (
                "dashboard",
                GuiSection::Dashboard,
                (|_: &mut GuiState| {}) as fn(&mut GuiState),
            ),
            ("disk", GuiSection::Disk, |_| {}),
            ("radar-forensics", GuiSection::JunkRadar, |s| {
                s.radar_subview = RadarSubView::CausalForensics;
            }),
            ("settings-helper", GuiSection::Settings, |s| {
                s.settings_tab = SettingsTab::SystemHelper;
            }),
        ] {
            let mut st = base.clone();
            st.config.lang = lang;
            st.section = sec;
            setup(&mut st);
            let mut rt = Runtime::new(st, view_gui, viewport, Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);
            assert_clean(&rt, &format!("{lang:?}-{label}"), viewport);
        }
    }

    // Confirm tampered/expired/unsigned/hard-blocked proposals CANNOT open the apply confirm modal.
    for (bad_status, bad_can_apply, bad_expired, bad_hard_blocked) in [
        (ProposalVerifyStatus::SignatureMismatch, false, false, 0),
        (ProposalVerifyStatus::UnsignedNoDeviceKey, false, false, 0),
        (ProposalVerifyStatus::Expired, false, true, 0),
        (ProposalVerifyStatus::Verified, true, false, 1),
    ] {
        let mut bad = base.clone();
        bad.verified_proposal = Some(Box::new(VerifiedProposalInspection {
            proposal: valid_proposal.clone(),
            status: bad_status,
            mac_verified: bad_status == ProposalVerifyStatus::Verified,
            can_apply: bad_can_apply,
            expired: bad_expired,
            hard_blocked_count: bad_hard_blocked,
            nested_marker_count: 0,
            item_risks: Vec::new(),
            warnings: vec!["blocked".into()],
        }));
        let mut tx = rune::Tx::default();
        broomie_gui::GuiHost::dispatch_action(
            &mut bad,
            &mut tx,
            GuiAction::RequestApplySignedProposal,
        );
        assert!(
            bad.confirm_modal.is_none(),
            "proposal status {bad_status:?} (hard_blocked={bad_hard_blocked}) must not open confirm modal"
        );
    }

    // Confirm ForensicsRemediate gates both CleanCachePath and PruneWorktree behind confirm_modal
    // with non-empty allowed_root.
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
        let mut st = base.clone();
        let mut tx = rune::Tx::default();
        broomie_gui::GuiHost::dispatch_action(
            &mut st,
            &mut tx,
            GuiAction::RequestForensicsRemediate(rem),
        );
        assert!(matches!(
            st.confirm_modal.as_ref().map(|m| &m.action),
            Some(GuiConfirmAction::ForensicsRemediate { .. })
        ));
    }

    let _ = (
        CausalForensicsGraph::default(),
        CausalSpikeAttribution {
            spike_id: "s".into(),
            bucket_start: Utc::now(),
            bucket_end: Utc::now(),
            spike_bytes: 0,
            network_rx_bytes_per_sec: 0,
            primary_cause_node_id: None,
            target_node_id: None,
            explanation: String::new(),
            confidence: 0.0,
            remediations: Vec::new(),
        },
    );

    // Confirm all 6 mutating actions gate via confirm_modal.
    for (act, check) in [
        (
            GuiAction::RequestRewindAgentFlightSession {
                session_id: "fl-1".into(),
                harness_id: "claude".into(),
                checkpoint_file_count: 3,
            },
            (|m: &GuiConfirmAction| matches!(m, GuiConfirmAction::RewindAgentFlightSession { .. }))
                as fn(&GuiConfirmAction) -> bool,
        ),
        (
            GuiAction::MigrateMcpSecret {
                config_path: PathBuf::from("/tmp/.cursor/mcp.json"),
                server_name: "fetch".into(),
                env_var: "TOKEN".into(),
                dry_run: false,
            },
            |m| matches!(m, GuiConfirmAction::MigrateMcpSecretToKeychain { .. }),
        ),
        (GuiAction::RequestInstallHelperService, |m| {
            matches!(m, GuiConfirmAction::InstallHelperService { .. })
        }),
        (
            GuiAction::RequestDeduplicateWorktreeReflinks { repo_root: None },
            |m| matches!(m, GuiConfirmAction::DeduplicateWorktreeReflinks { .. }),
        ),
        (GuiAction::RequestApplySignedProposal, |m| {
            matches!(m, GuiConfirmAction::ApplySignedCleanupProposal { .. })
        }),
    ] {
        let mut st = base.clone();
        let mut tx = rune::Tx::default();
        broomie_gui::GuiHost::dispatch_action(&mut st, &mut tx, act);
        let modal_action = st.confirm_modal.as_ref().map(|m| &m.action);
        assert!(modal_action.is_some_and(check));
    }

    // Also verify Firewall Isolate/Reap button gates behind GuiConfirmAction::ReapAgents.
    let mut fw_st = base;
    fw_st.section = GuiSection::Agents;
    fw_st.agents_subview = AgentsSubView::FlightRecorder;
    let mut fw_rt = Runtime::new(fw_st, view_gui, viewport, Env::new(true, 1.0));
    fw_rt.frame(0.0);
    fw_rt.frame(0.05);
    let (fx, fy) = fw_rt.find("agents-firewall-reap-0").unwrap();
    fw_rt.pointer_down(fx, fy);
    fw_rt.pointer_up(fx, fy);
    fw_rt.frame(0.0);
    assert!(matches!(
        fw_rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::ReapAgents { .. })
    ));
}
