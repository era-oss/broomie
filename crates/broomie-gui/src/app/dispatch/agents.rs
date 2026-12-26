use broomie_core::{CoreCommand, Language, ProposalVerifyStatus};
use broomie_i18n::{tr, tr_fmt};

use crate::app::tasks::{SpawnOutcome, TaskSlot};
use crate::app::tray_poll::RuneAppState;
use crate::state::{
    AgentsSubView, GuiAction, GuiConfirmAction, GuiConfirmModal, GuiState, GuiToastLevel,
    RadarSubView, build_apply_signed_proposal_confirm_modal,
    build_dedupe_worktree_reflinks_confirm_modal, build_forensics_remediate_confirm_modal,
    build_install_helper_confirm_modal, build_migrate_mcp_secret_confirm_modal,
    build_rewind_flight_confirm_modal, build_uninstall_helper_confirm_modal,
    build_winapp2_import_confirm_modal,
};

use super::*;

fn format_reap_action_label(lang: Language, action: &broomie_core::monitor::ReapAction) -> String {
    match action {
        broomie_core::monitor::ReapAction::GracefulKill { pid } => tr_fmt(
            lang,
            "gui_m.dispatch.reap_graceful",
            &[("pid", &pid.to_string())],
        ),
        broomie_core::monitor::ReapAction::ForceTreeKill { pid } => tr_fmt(
            lang,
            "gui_m.dispatch.reap_force_tree",
            &[("pid", &pid.to_string())],
        ),
        broomie_core::monitor::ReapAction::ReapZombieParent {
            zombie_pid,
            parent_pid,
            ..
        } => tr_fmt(
            lang,
            "gui_m.dispatch.reap_zombie_parent",
            &[
                ("zombie", &zombie_pid.to_string()),
                ("parent", &parent_pid.to_string()),
            ],
        ),
        broomie_core::monitor::ReapAction::ReapAllOrphans { force } => tr(
            lang,
            if *force {
                "gui_m.dispatch.reap_all_orphans_force"
            } else {
                "gui_m.dispatch.reap_all_orphans"
            },
        )
        .to_string(),
    }
}

pub(in crate::app) fn apply_v12_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::SetAgentsSubView(sv) => {
            gui.active_filter_menu = None;
            gui.agents_subview = *sv;
            gui.keyboard_list_cursor = None;
        }
        GuiAction::OpenSupportedAgentsCatalog => {
            gui.supported_agents_catalog_open = true;
        }
        GuiAction::CloseSupportedAgentsCatalog => {
            gui.supported_agents_catalog_open = false;
        }
        GuiAction::ToggleMcpProbeLive => {
            gui.mcp_probe_live = !gui.mcp_probe_live;
        }
        GuiAction::SetMcpSetupProfile(choice) => {
            gui.mcp_setup_profile = *choice;
        }
        GuiAction::SetSecretCelFilter(filter) => {
            gui.secret_cel_filter = filter
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        GuiAction::ToggleSecretVerifyLive => {
            gui.secret_verify_live = !gui.secret_verify_live;
        }
        GuiAction::ToggleAgentFlightRecorderEnabled => {
            let next = !gui.settings_draft.agent_flight_recorder_enabled;
            gui.settings_draft.agent_flight_recorder_enabled = next;
            gui.config.agent_flight_recorder_enabled = next;
        }
        GuiAction::ToggleMcpFirewallEnabled => {
            let next = !gui.settings_draft.mcp_firewall_enabled;
            gui.settings_draft.mcp_firewall_enabled = next;
            gui.config.mcp_firewall_enabled = next;
        }
        GuiAction::ToggleTerminateOnFlightRewind => {
            gui.flight_terminate_on_rewind = !gui.flight_terminate_on_rewind;
        }
        GuiAction::SetProposalUriDraft(uri) => {
            gui.proposal_uri_draft = uri.clone();
            #[cfg(feature = "rune-ui")]
            if gui.v14_edits.proposal_uri.text != *uri {
                gui.v14_edits.proposal_uri.text = uri.clone();
            }
        }
        GuiAction::ToggleDiskReflinkOverlay => {
            gui.disk_reflink_overlay_enabled = !gui.disk_reflink_overlay_enabled;
            gui.treemap_cache.invalidate();
        }
        GuiAction::ToggleHelperOptIn => {
            let next = !gui.settings_draft.helper_opt_in_enabled;
            gui.settings_draft.helper_opt_in_enabled = next;
            gui.config.helper_opt_in_enabled = next;
        }
        GuiAction::RequestImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
        } => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "winapp2.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_winapp2_import_confirm_modal(
                    lang,
                    source_label.clone(),
                    ini_content.clone(),
                    expected_sha256.clone(),
                ));
            }
        }
        _ => {
            super::monitor::apply_v13_sync_action(gui, action);
        }
    }
}

pub(in crate::app) fn open_signed_proposal_confirm_or_feedback(gui: &mut GuiState) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "proposal.readonly_mcp_hint").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "proposal.title"), msg, None);
        return;
    }
    let Some(insp) = gui.verified_proposal.as_ref() else {
        gui.status_message = tr(lang, "proposal.empty").to_string();
        return;
    };
    if insp.expired || matches!(insp.status, ProposalVerifyStatus::Expired) {
        let msg = tr(lang, "proposal.expired_warning").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Error, tr(lang, "proposal.title"), msg, None);
        return;
    }
    if matches!(insp.status, ProposalVerifyStatus::UnsignedNoDeviceKey) {
        let msg = tr(lang, "proposal.mac_unverified_readonly").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "proposal.title"), msg, None);
        return;
    }
    if matches!(
        insp.status,
        ProposalVerifyStatus::SignatureMismatch | ProposalVerifyStatus::HashMismatch
    ) {
        let msg = tr(lang, "proposal.tampered_warning").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Error, tr(lang, "proposal.title"), msg, None);
        return;
    }
    if !insp.can_apply
        || insp.status != ProposalVerifyStatus::Verified
        || insp.hard_blocked_count > 0
    {
        let msg = tr(lang, "proposal.tampered_warning").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "proposal.title"), msg, None);
        return;
    }
    gui.confirm_modal = Some(build_apply_signed_proposal_confirm_modal(
        lang,
        insp.proposal.proposal_hash.clone(),
        &insp.proposal.uri,
        insp.proposal.summary.clone(),
        insp.proposal.plan.items.len(),
        insp.proposal.plan.total_bytes,
        insp.proposal.deletion_mode,
    ));
}

pub(in crate::app) fn find_agent_node_name(
    nodes: &[broomie_core::monitor::AgentNode],
    pid: u32,
) -> Option<String> {
    for node in nodes {
        if node.pid == pid {
            return Some(node.name.clone());
        }
        if let Some(found) = find_agent_node_name(&node.children, pid) {
            return Some(found);
        }
    }
    None
}

pub(in crate::app) fn resolve_process_display_name(gui: &GuiState, pid: u32) -> Option<String> {
    if let Some(res) = &gui.resources
        && let Some(proc_entry) = res.top_processes.iter().find(|p| p.pid == pid)
    {
        return Some(proc_entry.name.clone());
    }
    if let Some(app) = gui.aggregated_apps.iter().find(|g| g.pids.contains(&pid)) {
        return Some(app.display_name.clone());
    }
    if let Some(bw) = &gui.process_bandwidth
        && let Some(entry) = bw.processes.iter().find(|p| p.pid == pid)
    {
        return Some(entry.process_name.clone());
    }
    if let Some(tree) = &gui.agents
        && let Some(name) = find_agent_node_name(&tree.roots, pid)
    {
        return Some(name);
    }
    None
}

pub(super) fn try_dispatch_headless(gui: &mut GuiState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::ScanAgentUsage { .. } => {
            gui.status_message = tr(gui.active_lang(), "agent_usage.title").to_string();
        }
        GuiAction::AuditMcpSecurity { .. } => {
            gui.status_message = tr(gui.active_lang(), "mcp_sec.title").to_string();
        }
        GuiAction::DetectMcpClientTargets | GuiAction::InstallMcpClientConfigs { .. } => {
            gui.status_message = tr(gui.active_lang(), "mcp_setup.title").to_string();
        }
        GuiAction::MigrateMcpSecret {
            config_path,
            server_name,
            env_var,
            dry_run,
        } => {
            if dry_run {
                gui.status_message = tr_fmt(
                    gui.active_lang(),
                    "gui_m.dispatch.migrate_secret_dry",
                    &[("server", &server_name), ("env", &env_var)],
                );
            } else {
                gui.confirm_modal = Some(build_migrate_mcp_secret_confirm_modal(
                    gui.active_lang(),
                    config_path,
                    server_name,
                    env_var,
                ));
            }
        }
        GuiAction::AuditSecretHygieneAdvanced => {
            gui.status_message = tr(gui.active_lang(), "mcp_sec.title").to_string();
        }
        GuiAction::SampleMcpFirewall => {
            gui.status_message = tr(gui.active_lang(), "firewall.title").to_string();
        }
        GuiAction::RequestReapAgents { action, dry_run } => {
            let lang = gui.active_lang();
            let action_label = format_reap_action_label(lang, &action);
            if dry_run {
                gui.status_message = tr_fmt(
                    lang,
                    "gui_m.dispatch.reap_dry_run",
                    &[("action", &action_label)],
                );
            } else {
                gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(lang, "gui.modal.confirm_reap_title").to_string(),
                    message: tr_fmt(
                        lang,
                        "gui_m.dispatch.reap_confirm",
                        &[("action", &action_label)],
                    ),
                    is_danger: true,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::ReapAgents { action, dry_run },
                });
            }
        }
        GuiAction::RefreshAgentFlightSessions | GuiAction::CaptureAgentFlightCheckpoint(_) => {
            gui.status_message = tr(gui.active_lang(), "flight.title").to_string();
        }
        GuiAction::RequestRewindAgentFlightSession {
            session_id,
            harness_id,
            checkpoint_file_count,
        } => {
            let cwd_label = gui
                .flight_sessions
                .iter()
                .find(|sess| sess.session_id == session_id)
                .and_then(|sess| sess.cwd.as_deref())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| ".".to_string());
            gui.confirm_modal = Some(build_rewind_flight_confirm_modal(
                gui.active_lang(),
                session_id,
                &harness_id,
                &cwd_label,
                checkpoint_file_count,
                gui.flight_terminate_on_rewind,
            ));
        }
        GuiAction::DryRunRewindAgentFlightSession { session_id } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.rewind_dry_run",
                &[("id", &session_id)],
            );
        }
        GuiAction::ProposeSignedCleanupPlan { .. }
        | GuiAction::VerifySignedCleanupProposal { .. } => {
            gui.status_message = tr(gui.active_lang(), "proposal.title").to_string();
        }
        GuiAction::RequestApplySignedProposal => {
            open_signed_proposal_confirm_or_feedback(gui);
        }
        GuiAction::DryRunSignedProposal { proposal_hash } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.proposal_dry_run",
                &[("hash", &proposal_hash)],
            );
        }
        GuiAction::BuildCausalForensicsGraph { .. } => {
            gui.status_message = tr(gui.active_lang(), "forensics.title").to_string();
        }
        GuiAction::RequestForensicsRemediate(action) => {
            gui.confirm_modal = Some(build_forensics_remediate_confirm_modal(
                gui.active_lang(),
                action.clone(),
            ));
        }
        GuiAction::RequestDeduplicateWorktreeReflinks { repo_root } => {
            let reclaimable = gui
                .disk_tree_extras
                .as_ref()
                .map(|e| e.reflink_reclaimable_bytes)
                .unwrap_or(0);
            gui.confirm_modal = Some(build_dedupe_worktree_reflinks_confirm_modal(
                gui.active_lang(),
                repo_root.clone(),
                reclaimable,
            ));
        }
        GuiAction::DryRunDeduplicateWorktreeReflinks { .. } => {
            gui.status_message = tr(gui.active_lang(), "worktree.dedupe_btn").to_string();
        }
        GuiAction::RefreshHelperStatus | GuiAction::DryRunInstallHelperService => {
            gui.status_message = tr(gui.active_lang(), "helper.title").to_string();
        }
        GuiAction::RequestInstallHelperService => {
            gui.confirm_modal = Some(build_install_helper_confirm_modal(gui.active_lang()));
        }
        GuiAction::RequestUninstallHelperService => {
            gui.confirm_modal = Some(build_uninstall_helper_confirm_modal(gui.active_lang()));
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

pub(super) fn try_dispatch_live(s: &mut RuneAppState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::RequestReapAgents { action, dry_run } => {
            if dry_run {
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ReapAgents {
                        action,
                        dry_run: true,
                    },
                );
            } else {
                let lang = s.gui.active_lang();
                let action_label = format_reap_action_label(lang, &action);
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(lang, "gui.modal.confirm_reap_title").to_string(),
                    message: tr_fmt(
                        lang,
                        "gui_m.dispatch.reap_confirm",
                        &[("action", &action_label)],
                    ),
                    is_danger: true,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::ReapAgents { action, dry_run },
                });
            }
        }
        GuiAction::SetAgentsSubView(sv) => match sv {
            AgentsSubView::UsageCost if s.gui.agent_ingest.is_none() => {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Agents,
                    CoreCommand::ListAgentIngestSessions { limit: 25 },
                    false,
                );
            }
            AgentsSubView::McpSecurity if !s.gui.mcp_client_targets_loaded => {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Agents,
                    CoreCommand::DetectMcpClientTargets,
                    false,
                );
            }
            AgentsSubView::FlightRecorder
                if s.gui.flight_sessions.is_empty() || s.gui.mcp_firewall.is_none() =>
            {
                let _ = s.try_spawn_scan(
                    TaskSlot::Agents,
                    vec![
                        CoreCommand::ListAgentFlightSessions { limit: 30 },
                        CoreCommand::SampleMcpFirewall,
                    ],
                    false,
                );
            }
            _ => {}
        },
        GuiAction::SetRadarSubView(RadarSubView::CausalForensics)
            if s.gui.causal_forensics.is_none() =>
        {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Radar,
                CoreCommand::BuildCausalForensicsGraph {
                    since_hours: s.gui.radar_since_hours,
                },
                false,
            );
        }
        GuiAction::ScanAgentUsage { persist_offsets } => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Agents,
                CoreCommand::ScanAgentUsage { persist_offsets },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::AuditMcpSecurity { probe_live_schemas } => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Agents,
                CoreCommand::AuditMcpSecurity {
                    probe_live_schemas,
                    project_roots: Vec::new(),
                },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::DetectMcpClientTargets => {
            s.spawn_command(TaskSlot::Agents, CoreCommand::DetectMcpClientTargets);
        }
        GuiAction::InstallMcpClientConfigs {
            selection,
            profile,
            dry_run,
            uninstall,
        } => {
            s.gui.mcp_setup_busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::InstallMcpClientConfigs {
                    request: broomie_core::McpInstallRequest {
                        selection,
                        profile: profile.as_str().to_string(),
                        dry_run,
                        uninstall,
                        command_override: None,
                    },
                },
            );
        }
        GuiAction::PinMcpBaseline { server_id, approve } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::PinMcpBaseline { server_id, approve },
            );
        }
        GuiAction::MigrateMcpSecret {
            config_path,
            server_name,
            env_var,
            dry_run,
        } => {
            if dry_run {
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::MigrateMcpSecretToKeychain {
                        config_path,
                        server_name,
                        env_var,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(build_migrate_mcp_secret_confirm_modal(
                    s.gui.active_lang(),
                    config_path,
                    server_name,
                    env_var,
                ));
            }
        }
        GuiAction::AuditSecretHygieneAdvanced => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Privacy,
                CoreCommand::AuditSecretHygieneAdvanced {
                    max_files: 64,
                    cel_filter: s.gui.secret_cel_filter.clone(),
                    verify_live: s.gui.secret_verify_live,
                },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::SampleMcpFirewall => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::Agents, CoreCommand::SampleMcpFirewall, true);
        }
        GuiAction::RefreshAgentFlightSessions => {
            s.spawn_command(
                TaskSlot::Agents,
                CoreCommand::ListAgentFlightSessions { limit: 30 },
            );
        }
        GuiAction::CaptureAgentFlightCheckpoint(pid) => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CaptureAgentFlightCheckpoint { pid },
            );
        }
        GuiAction::RequestRewindAgentFlightSession {
            session_id,
            harness_id,
            checkpoint_file_count,
        } => {
            let cwd_label = s
                .gui
                .flight_sessions
                .iter()
                .find(|sess| sess.session_id == session_id)
                .and_then(|sess| sess.cwd.as_deref())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| ".".to_string());
            s.gui.confirm_modal = Some(build_rewind_flight_confirm_modal(
                s.gui.active_lang(),
                session_id,
                &harness_id,
                &cwd_label,
                checkpoint_file_count,
                s.gui.flight_terminate_on_rewind,
            ));
        }
        GuiAction::DryRunRewindAgentFlightSession { session_id } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::RewindAgentFlightSession {
                    session_id,
                    terminate_agent: false,
                    dry_run: true,
                },
            );
        }
        GuiAction::ToggleAgentFlightRecorderEnabled
        | GuiAction::ToggleMcpFirewallEnabled
        | GuiAction::ToggleHelperOptIn => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::ProposeSignedCleanupPlan { profile, summary } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Plan,
                CoreCommand::ProposeSignedCleanupPlan {
                    profile,
                    deletion_mode: s.gui.deletion_mode,
                    summary,
                    persist: true,
                },
            );
        }
        GuiAction::VerifySignedCleanupProposal { uri_or_hash } => {
            let target = if uri_or_hash.trim().is_empty() {
                s.gui.proposal_uri_draft.trim().to_string()
            } else {
                uri_or_hash.trim().to_string()
            };
            if !target.is_empty() {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Plan,
                    CoreCommand::VerifySignedCleanupProposal {
                        uri_or_hash: target,
                        raw_json: None,
                    },
                );
            }
        }
        GuiAction::RequestApplySignedProposal => {
            open_signed_proposal_confirm_or_feedback(&mut s.gui);
        }
        GuiAction::DryRunSignedProposal { proposal_hash } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplySignedCleanupProposal {
                    proposal_hash,
                    dry_run: true,
                },
            );
        }
        GuiAction::BuildCausalForensicsGraph { since_hours } => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Radar,
                CoreCommand::BuildCausalForensicsGraph { since_hours },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::RequestForensicsRemediate(action) => {
            s.gui.confirm_modal = Some(build_forensics_remediate_confirm_modal(
                s.gui.active_lang(),
                action,
            ));
        }
        GuiAction::RequestDeduplicateWorktreeReflinks { repo_root } => {
            let reclaimable = s
                .gui
                .disk_tree_extras
                .as_ref()
                .map(|e| e.reflink_reclaimable_bytes)
                .unwrap_or(0);
            s.gui.confirm_modal = Some(build_dedupe_worktree_reflinks_confirm_modal(
                s.gui.active_lang(),
                repo_root,
                reclaimable,
            ));
        }
        GuiAction::DryRunDeduplicateWorktreeReflinks { repo_root } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::DeduplicateWorktreeReflinks {
                    repo_root,
                    dry_run: true,
                },
            );
        }
        GuiAction::RefreshHelperStatus => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::GetHelperStatus);
        }
        GuiAction::RequestInstallHelperService => {
            s.gui.confirm_modal = Some(build_install_helper_confirm_modal(s.gui.active_lang()));
        }
        GuiAction::RequestUninstallHelperService => {
            s.gui.confirm_modal = Some(build_uninstall_helper_confirm_modal(s.gui.active_lang()));
        }
        GuiAction::DryRunInstallHelperService => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::InstallHelperService { dry_run: true },
            );
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}
