use std::path::PathBuf;

use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{AgentState, ForensicsRemediationAction, ReapAction};
use broomie_core::{CoreCommand, DeletionMode, ScanProfile, UiMode, clean_item_from_hygiene_path};

use crate::action::Action;
use crate::i18n::{tr, tr_fmt, tr_pick};

use crate::app::state::{
    AgentsSubView, AppState, BusyOp, ConfirmAction, ConfirmModal, FocusPane, RadarSubView,
    StatusLevel, TabId, TuiEffect, clamp_index,
};

use super::ActionDispatch;

impl AppState {
    pub(super) fn apply_agents_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::SelectAgentsSubView(sub) => {
                if !sub.visible_in(self.ui_mode()) && !self.is_power_mode() {
                    let sub_label = format!("{sub:?}");
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(&sub_label)));
                }
                self.active_tab = TabId::Agents;
                self.agents_subview = sub;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.record_nav_breadcrumb();
                effects.extend(self.effects_for_agents_subview());
            }
            Action::ReapSelected => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::GracefulKill { pid: node.pid };
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Send SIGTERM -> SIGKILL to agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        &format!(
                            "Gửi SIGTERM -> SIGKILL tới agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::ReapAgent(reap),
                    });
                }
            }
            Action::ForceTreeKill => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::ForceTreeKill { pid: node.pid };
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Force tree-kill process group rooted at `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        &format!(
                            "Buộc diệt toàn bộ cây tiến trình gốc `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::ReapAgent(reap),
                    });
                }
            }
            Action::ReapParent => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    if node.state == AgentState::TrueZombie
                        && let Some(parent_pid) = node.ppid
                    {
                        let reap = ReapAction::ReapZombieParent {
                            zombie_pid: node.pid,
                            parent_pid,
                            force_parent_kill: false,
                        };
                        let message = tr_pick(
                            self.language,
                            &format!(
                                "Send SIGCHLD / reap parent PID {parent_pid} for zombie PID {}?",
                                node.pid
                            ),
                            &format!(
                                "Gửi SIGCHLD / thu hồi tiến trình cha PID {parent_pid} cho zombie PID {}?",
                                node.pid
                            ),
                        )
                        .to_string();
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::ReapAgent(reap),
                        });
                    } else {
                        let msg = tr_pick(
                            self.language,
                            "Selected process is not a TrueZombie with known parent PID.",
                            "Tiến trình đang chọn không phải TrueZombie có PID cha xác định.",
                        );
                        self.set_banner(StatusLevel::Warning, msg);
                    }
                }
            }
            Action::ReapAllOrphans => {
                let message = tr_pick(
                    self.language,
                    "Reap all orphaned coding agent helpers and runaways?",
                    "Dọn tất cả tiến trình phụ Agent mồ côi và quá tải?",
                )
                .to_string();
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "modal.confirm_title").to_string(),
                    message,
                    action: ConfirmAction::ReapAgent(ReapAction::ReapAllOrphans { force: false }),
                });
            }
            Action::TakeSnapshot => {
                self.start_busy(BusyOp::Snapshot, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::TakeJunkSnapshot));
                if !self.is_scan_active(BusyOp::JunkReport, Some("scan.junk_radar")) {
                    self.start_busy(BusyOp::JunkReport, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport {
                        since_hours: 168,
                    }));
                }
            }
            Action::InstallRadarTimer => {
                self.start_busy(BusyOp::RadarTimer, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::InstallRadarTimer {
                    interval_minutes: self.config.radar_interval_minutes.max(1),
                }));
            }
            Action::UninstallRadarTimer => {
                self.start_busy(BusyOp::RadarTimer, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::UninstallRadarTimer));
            }
            Action::ToggleSentinelService => {
                let installed = self
                    .sentinel_status
                    .as_ref()
                    .is_some_and(|s| s.service_installed);
                self.sentinel_toggle_pending = true;
                let label = tr(self.language, "status.sentinel_updating").to_string();
                self.start_busy(BusyOp::SentinelService, Some(label));
                if installed {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::UninstallSentinelService,
                    ));
                } else {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InstallSentinelService));
                }
            }
            Action::CleanSentinelLeftovers => {
                effects.extend(self.request_clean_sentinel_leftovers());
            }
            Action::ReapAllOrphansDryRun => {
                let label = tr(self.language, "status.reaping").to_string();
                self.start_busy(BusyOp::Reap, Some(label));
                effects.push(TuiEffect::DispatchCore(CoreCommand::ReapAgents {
                    action: ReapAction::ReapAllOrphans { force: false },
                    dry_run: true,
                }));
            }
            Action::ToggleAgentsCatalog => {
                self.agents_catalog_open = !self.agents_catalog_open;
                self.agents_catalog_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ScanAgentUsage => {
                if self.guard_scan_not_active(BusyOp::AgentUsage, Some("scan.agent_usage")) {
                    self.start_busy(
                        BusyOp::AgentUsage,
                        Some(tr(self.language, "agent_usage.scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAgentUsage {
                        persist_offsets: true,
                    }));
                }
            }
            Action::ToggleMcpProbeLive => {
                self.mcp_probe_live_schemas = !self.mcp_probe_live_schemas;
                if self.guard_scan_not_active(BusyOp::McpSecurity, Some("scan.mcp_security")) {
                    let roots = vec![self.disk_root.clone()];
                    self.start_busy(
                        BusyOp::McpSecurity,
                        Some(tr(self.language, "mcp_sec.audit_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::AuditMcpSecurity {
                        probe_live_schemas: self.mcp_probe_live_schemas,
                        project_roots: roots,
                    }));
                }
            }
            Action::PinMcpBaseline => {
                let server_id = self.selected_mcp_server_id();
                if let Some(server_id) = server_id {
                    self.start_busy(
                        BusyOp::McpPinBaseline,
                        Some(tr(self.language, "mcp_sec.pin_approve_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PinMcpBaseline {
                        server_id,
                        approve: true,
                    }));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "mcp_sec.empty"));
                }
            }
            Action::MigrateMcpSecret => {
                if let Some((config_path, server_name, env_var)) = self.selected_mcp_secret_target()
                {
                    let message = format!(
                        "{} ({server_name} • {env_var} -> {})",
                        tr(self.language, "mcp_sec.secret_run_note"),
                        config_path.display()
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "mcp_sec.keychain_migrate_btn").to_string(),
                        message,
                        action: ConfirmAction::MigrateMcpSecretToKeychain {
                            config_path,
                            server_name,
                            env_var,
                            dry_run: false,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "mcp_sec.empty"));
                }
            }
            Action::SampleMcpFirewall => {
                if self.guard_scan_not_active(BusyOp::McpFirewall, Some("scan.mcp_firewall")) {
                    self.start_busy(
                        BusyOp::McpFirewall,
                        Some(tr(self.language, "firewall.sample_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleMcpFirewall));
                }
            }
            Action::IsolateMcpSubtree => {
                if let Some(alert) = self.mcp_firewall.as_ref().and_then(|r| {
                    r.alerts
                        .get(clamp_index(self.firewall_selected, r.alerts.len()))
                }) {
                    let message = tr_fmt(
                        self.language,
                        "firewall.isolate_reap_confirm",
                        &[
                            ("name", &alert.server_name),
                            ("pid", &alert.mcp_pid.to_string()),
                        ],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "firewall.isolate_reap_btn").to_string(),
                        message,
                        action: ConfirmAction::IsolateMcpFirewallSubtree {
                            server_name: alert.server_name.clone(),
                            mcp_pid: alert.mcp_pid,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "firewall.empty"));
                }
            }
            Action::CaptureFlightCheckpoint => {
                let target_pid = self
                    .selected_agent_tree_path()
                    .and_then(|(path, _)| path.last().copied())
                    .or_else(|| {
                        self.flight_sessions
                            .get(clamp_index(
                                self.flight_selected,
                                self.flight_sessions.len(),
                            ))
                            .map(|s| s.pid)
                    });
                if let Some(pid) = target_pid {
                    self.start_busy(
                        BusyOp::FlightCheckpoint,
                        Some(tr(self.language, "flight.cow_checkpoint_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::CaptureAgentFlightCheckpoint { pid },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "flight.empty"));
                }
            }
            Action::RewindFlightSession => {
                if let Some(sess) = self
                    .flight_sessions
                    .get(clamp_index(
                        self.flight_selected,
                        self.flight_sessions.len(),
                    ))
                    .cloned()
                {
                    let cwd_str = sess
                        .cwd
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| sess.session_id.clone());
                    let message =
                        tr_fmt(self.language, "flight.rewind_confirm", &[("cwd", &cwd_str)]);
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "flight.rewind_btn").to_string(),
                        message,
                        action: ConfirmAction::RewindAgentFlightSession {
                            session_id: sess.session_id,
                            terminate_agent: self.flight_terminate_on_rewind,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "flight.empty"));
                }
            }
            Action::ToggleFlightTerminateOnRewind => {
                self.flight_terminate_on_rewind = !self.flight_terminate_on_rewind;
            }
            Action::CreateSignedProposal => {
                self.start_busy(
                    BusyOp::ProposalPropose,
                    Some(tr(self.language, "proposal.create_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ProposeSignedCleanupPlan {
                        profile: ScanProfile::Quick,
                        deletion_mode: self.cleaner_deletion_mode,
                        summary: tr_pick(
                            self.language,
                            "TUI quick cleanup proposal",
                            "Đề xuất dọn dẹp nhanh từ TUI",
                        )
                        .to_string(),
                        persist: true,
                    },
                ));
            }
            Action::VerifySignedProposal => {
                if let Some(uri_or_hash) = self
                    .signed_proposals
                    .get(clamp_index(
                        self.proposal_selected,
                        self.signed_proposals.len(),
                    ))
                    .map(|p| p.uri.clone())
                {
                    self.start_busy(
                        BusyOp::ProposalVerify,
                        Some(tr(self.language, "proposal.verify_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::VerifySignedCleanupProposal {
                            uri_or_hash,
                            raw_json: None,
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "proposal.empty"));
                }
            }
            Action::DryRunSignedProposal => {
                if let Some(proposal_hash) = self
                    .signed_proposals
                    .get(clamp_index(
                        self.proposal_selected,
                        self.signed_proposals.len(),
                    ))
                    .map(|p| p.proposal_hash.clone())
                {
                    self.start_busy(
                        BusyOp::ProposalApply,
                        Some(tr(self.language, "proposal.dry_run_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ApplySignedCleanupProposal {
                            proposal_hash,
                            dry_run: true,
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "proposal.empty"));
                }
            }
            Action::ApplySignedProposal => {
                if let Some(prop) = self
                    .signed_proposals
                    .get(clamp_index(
                        self.proposal_selected,
                        self.signed_proposals.len(),
                    ))
                    .cloned()
                {
                    let count = prop.plan.items.len();
                    let message = tr_fmt(
                        self.language,
                        "proposal.apply_confirm",
                        &[("uri", &prop.uri), ("count", &count.to_string())],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "proposal.approve_apply_btn").to_string(),
                        message,
                        action: ConfirmAction::ApplySignedCleanupProposal {
                            proposal_hash: prop.proposal_hash,
                            uri: prop.uri,
                            item_count: count,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "proposal.empty"));
                }
            }
            Action::DedupeWorktreeReflinks => {
                let repo_root = self.selected_worktree_reflink_root();
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "worktree.dedupe_btn").to_string(),
                    message: tr(self.language, "worktree.dedupe_confirm").to_string(),
                    action: ConfirmAction::DeduplicateWorktreeReflinks { repo_root },
                });
            }
            Action::DryRunWorktreeReflinks => {
                let repo_root = self.selected_worktree_reflink_root();
                self.start_busy(
                    BusyOp::WorktreeReflink,
                    Some(tr(self.language, "worktree.dedupe_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::DeduplicateWorktreeReflinks {
                        repo_root,
                        dry_run: true,
                    },
                ));
            }
            Action::BuildCausalForensics => {
                if self
                    .guard_scan_not_active(BusyOp::CausalForensics, Some("scan.causal_forensics"))
                {
                    self.start_busy(
                        BusyOp::CausalForensics,
                        Some(tr(self.language, "forensics.build_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::BuildCausalForensicsGraph {
                            since_hours: self.causal_window_hours,
                        },
                    ));
                }
            }
            Action::RemediateCausalSpike => {
                effects.extend(self.request_remediate_selected_causal_spike());
            }
            Action::RefreshHelperStatus => {
                if self.guard_scan_not_active(BusyOp::HelperStatus, None) {
                    self.start_busy(
                        BusyOp::HelperStatus,
                        Some(tr(self.language, "helper.refresh_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::GetHelperStatus));
                }
            }
            Action::InstallHelperService => {
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "helper.install_btn").to_string(),
                    message: tr(self.language, "helper.install_confirm").to_string(),
                    action: ConfirmAction::InstallHelperService,
                });
            }
            Action::UninstallHelperService => {
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "helper.uninstall_btn").to_string(),
                    message: tr(self.language, "helper.uninstall_confirm").to_string(),
                    action: ConfirmAction::UninstallHelperService,
                });
            }
            Action::DryRunHelperInstall => {
                self.start_busy(
                    BusyOp::HelperInstall,
                    Some(tr(self.language, "helper.dry_run_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::InstallHelperService {
                    dry_run: true,
                }));
            }
            Action::CycleAuditModeFilter => {
                self.audit_mode_filter = self.audit_mode_filter.next();
                self.radar_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::CycleAuditOutcomeFilter => {
                self.audit_outcome_filter = self.audit_outcome_filter.next();
                self.radar_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn request_clean_sentinel_leftovers(&mut self) -> Vec<TuiEffect> {
        let events = self.filtered_sentinel_events();
        let idx = clamp_index(self.radar_selected, events.len());
        let Some(ev) = events.get(idx).copied() else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "tools.sentinel_events_empty"),
            );
            return Vec::new();
        };
        let Some(event_id) = ev.id else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "tools.no_matching_remnants"),
            );
            return Vec::new();
        };
        self.start_busy(
            BusyOp::SentinelLeftovers,
            Some(tr(self.language, "status.scanning").to_string()),
        );
        vec![TuiEffect::DispatchCore(
            CoreCommand::BuildSentinelLeftoverItems { event_id },
        )]
    }

    pub(super) fn radar_list_len(&self) -> usize {
        match self.radar_subview {
            RadarSubView::Writers => self.filtered_writers().len(),
            RadarSubView::Growth => self.filtered_growth().len(),
            RadarSubView::Audit => self.filtered_audit_logs().len(),
            RadarSubView::Sentinel => self.filtered_sentinel_events().len(),
        }
    }

    pub(super) fn radar_scroll_offset(&self) -> usize {
        match self.radar_subview {
            RadarSubView::Writers => self.radar_writers_table_state.offset(),
            RadarSubView::Growth => self.radar_growth_table_state.offset(),
            RadarSubView::Audit => self.radar_audit_table_state.offset(),
            RadarSubView::Sentinel => self.radar_sentinel_table_state.offset(),
        }
    }

    pub(super) fn trigger_junk_radar_scan(
        &mut self,
        scan_label: Option<String>,
        notify_if_busy: bool,
    ) -> Vec<TuiEffect> {
        if self.is_scan_active(BusyOp::JunkReport, Some("scan.junk_radar")) {
            if notify_if_busy {
                self.notify_scan_already_running();
            }
            return Vec::new();
        }
        self.start_busy(BusyOp::JunkReport, scan_label.clone());
        self.start_busy(BusyOp::AuditLogs, scan_label);
        self.start_busy(BusyOp::RadarTimer, None);
        self.start_busy(BusyOp::CausalForensics, None);
        vec![
            TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport { since_hours: 168 }),
            TuiEffect::DispatchCore(CoreCommand::ListAuditLogs { limit: 50 }),
            TuiEffect::DispatchCore(CoreCommand::RadarTimerStatus),
            TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
            TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
            TuiEffect::DispatchCore(CoreCommand::BuildCausalForensicsGraph {
                since_hours: self.causal_window_hours,
            }),
        ]
    }

    pub(super) fn effects_for_agents_subview(&mut self) -> Vec<TuiEffect> {
        match self.agents_subview {
            AgentsSubView::Agents => {
                if self.is_scan_active(BusyOp::AgentsScan, Some("scan.agents")) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::AgentsScan, None);
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
            }
            AgentsSubView::UsageCost => {
                if self.agent_usage.is_none()
                    && !self.is_scan_active(BusyOp::AgentUsage, Some("scan.agent_usage"))
                {
                    self.start_busy(BusyOp::AgentUsage, None);
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentUsage {
                        persist_offsets: true,
                    })]
                } else {
                    Vec::new()
                }
            }
            AgentsSubView::McpSecurity => {
                if self.mcp_security.is_none()
                    && !self.is_scan_active(BusyOp::McpSecurity, Some("scan.mcp_security"))
                {
                    let roots = vec![self.disk_root.clone()];
                    self.start_busy(BusyOp::McpSecurity, None);
                    vec![TuiEffect::DispatchCore(CoreCommand::AuditMcpSecurity {
                        probe_live_schemas: self.mcp_probe_live_schemas,
                        project_roots: roots,
                    })]
                } else {
                    Vec::new()
                }
            }
            AgentsSubView::FlightRecorder => {
                let mut effects = Vec::new();
                if self.flight_sessions.is_empty()
                    && !self.is_scan_active(BusyOp::FlightSessions, None)
                {
                    self.start_busy(BusyOp::FlightSessions, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ListAgentFlightSessions { limit: 50 },
                    ));
                }
                if self.mcp_firewall.is_none()
                    && !self.is_scan_active(BusyOp::McpFirewall, Some("scan.mcp_firewall"))
                {
                    self.start_busy(BusyOp::McpFirewall, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleMcpFirewall));
                }
                effects
            }
            AgentsSubView::Proposals => Vec::new(),
            AgentsSubView::JunkRadar => self.trigger_junk_radar_scan(None, false),
        }
    }

    pub(crate) fn selected_mcp_server_id(&self) -> Option<String> {
        let report = self.mcp_security.as_ref()?;
        if !report.findings.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.findings.len());
            if let Some(id) = report.findings.get(idx).and_then(|f| f.server_id.as_ref()) {
                return Some(id.clone());
            }
        }
        if !report.servers.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.servers.len());
            return report.servers.get(idx).map(|s| s.server_id.clone());
        }
        None
    }

    pub(super) fn selected_mcp_secret_target(&self) -> Option<(PathBuf, String, String)> {
        let report = self.mcp_security.as_ref()?;
        if !report.findings.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.findings.len());
            if let Some(f) = report.findings.get(idx)
                && let Some(sid) = &f.server_id
                && let Some(srv) = report.servers.iter().find(|s| &s.server_id == sid)
                && let Some(env_var) = srv.plaintext_secret_keys.first()
            {
                return Some((
                    srv.config_path.clone(),
                    srv.server_name.clone(),
                    env_var.clone(),
                ));
            }
        }
        if !report.servers.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.servers.len());
            if let Some(srv) = report.servers.get(idx)
                && let Some(env_var) = srv.plaintext_secret_keys.first()
            {
                return Some((
                    srv.config_path.clone(),
                    srv.server_name.clone(),
                    env_var.clone(),
                ));
            }
        }
        report.servers.iter().find_map(|srv| {
            srv.plaintext_secret_keys.first().map(|env_var| {
                (
                    srv.config_path.clone(),
                    srv.server_name.clone(),
                    env_var.clone(),
                )
            })
        })
    }

    pub(super) fn selected_worktree_reflink_root(&self) -> Option<PathBuf> {
        self.parent_disk_node()
            .map(|n| n.path.clone())
            .or_else(|| self.disk_tree.as_ref().map(|n| n.path.clone()))
            .or_else(|| Some(self.disk_root.clone()))
    }

    pub(super) fn request_remediate_selected_causal_spike(&mut self) -> Vec<TuiEffect> {
        let Some(graph) = &self.causal_forensics else {
            self.set_banner(StatusLevel::Info, tr(self.language, "forensics.empty"));
            return Vec::new();
        };
        if graph.spikes.is_empty() {
            self.set_banner(StatusLevel::Info, tr(self.language, "forensics.empty"));
            return Vec::new();
        }
        let idx = clamp_index(self.causal_spike_selected, graph.spikes.len());
        let spike = &graph.spikes[idx];
        let Some(rem) = spike.remediations.first().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "forensics.empty"));
            return Vec::new();
        };
        match rem {
            ForensicsRemediationAction::CleanCachePath {
                path,
                estimated_bytes,
                label,
            } => {
                let mut item = clean_item_from_hygiene_path(&path, false);
                item.size_bytes = item.size_bytes.max(estimated_bytes);
                let message = tr_fmt(
                    self.language,
                    "forensics.remediate_confirm",
                    &[("action", &label)],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "forensics.remediate_cache_btn").to_string(),
                    message,
                    action: ConfirmAction::CleanExplicitItems {
                        items: vec![item],
                        mode: DeletionMode::Trash,
                    },
                });
                Vec::new()
            }
            ForensicsRemediationAction::ReapOrphanMcp {
                pid,
                harness_id: _,
                label,
            } => {
                let message = tr_fmt(
                    self.language,
                    "forensics.remediate_confirm",
                    &[("action", &label)],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "forensics.remediate_orphan_btn").to_string(),
                    message,
                    action: ConfirmAction::ReapAgent(ReapAction::GracefulKill { pid }),
                });
                Vec::new()
            }
            ForensicsRemediationAction::PruneWorktree {
                worktree_path,
                branch: _,
                label,
            } => {
                let message = tr_fmt(
                    self.language,
                    "forensics.remediate_confirm",
                    &[("action", &label)],
                );
                let item = CleanItem {
                    id: format!("forensics-wt:{}", worktree_path.display()),
                    cleaner_id: "git_worktree".to_string(),
                    label,
                    allowed_root: worktree_path.parent().map(PathBuf::from),
                    path: worktree_path,
                    size_bytes: 0,
                    file_count: 1,
                    category: CleanerCategory::DevGlobal,
                    risk: RiskLevel::Caution,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some("Causal Forensics worktree prune".to_string()),
                };
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "forensics.remediate_worktree_btn").to_string(),
                    message,
                    action: ConfirmAction::CleanExplicitItems {
                        items: vec![item],
                        mode: DeletionMode::Trash,
                    },
                });
                Vec::new()
            }
        }
    }
}
