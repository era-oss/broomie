use broomie_core::storage::{AuditLedgerEntry, StorageDb};
use broomie_core::{CoreEvent, SnapshotRef};

use crate::app::state::{AppState, BusyOp, StatusLevel, TabId};
use crate::i18n::{tr, tr_fmt};

use super::EventOutcome;

impl AppState {
    pub(super) fn apply_m3_event(&mut self, event: CoreEvent) -> EventOutcome {
        match event {
            CoreEvent::PreMutationSnapshotRolledBack(outcome) => {
                let id = outcome.snapshot_ref.id.clone();
                let provider = format!("{:?}", outcome.snapshot_ref.provider);
                self.set_banner(
                    StatusLevel::Success,
                    tr_fmt(
                        self.language,
                        "tui_m.pm.rollback_done",
                        &[("id", &id), ("provider", &provider)],
                    ),
                );
                EventOutcome::Handled
            }
            CoreEvent::LlmProfileTested(result) => {
                let msg = tr_fmt(
                    self.language,
                    "tui_m.llm.probe_result",
                    &[
                        ("id", &result.profile_id),
                        ("ok", if result.ok { "true" } else { "false" }),
                        ("ms", &result.latency_ms.to_string()),
                        ("detail", &result.detail),
                    ],
                );
                self.set_banner(
                    if result.ok {
                        StatusLevel::Success
                    } else {
                        StatusLevel::Error
                    },
                    msg,
                );
                self.llm_last_probe = Some((result.profile_id.clone(), *result));
                EventOutcome::Handled
            }
            CoreEvent::LlmModelsListed {
                profile_id: _,
                models,
            } => {
                self.llm_fetched_models = models;
                self.llm_overlay_model_selected = 0;
                if !self.llm_fetched_models.is_empty() && self.show_llm_overlay {
                    self.llm_overlay_models_picker = true;
                    self.llm_overlay_preset_picker = false;
                }
                EventOutcome::Handled
            }
            CoreEvent::AuditChainVerified(report) => {
                let msg = if report.valid {
                    tr_fmt(
                        self.language,
                        "tui_m.audit.chain_valid",
                        &[("count", &report.verified_entries.to_string())],
                    )
                } else {
                    let id = report
                        .first_broken_id
                        .map_or_else(|| "?".to_string(), |v| v.to_string());
                    tr_fmt(self.language, "tui_m.audit.chain_broken", &[("id", &id)])
                };
                self.set_banner(
                    if report.valid {
                        StatusLevel::Success
                    } else {
                        StatusLevel::Error
                    },
                    msg,
                );
                self.audit_chain_verification = Some(report);
                EventOutcome::Handled
            }
            CoreEvent::BackupsAudited(report) => {
                self.backup_health = Some(report);
                EventOutcome::Handled
            }
            CoreEvent::AiModelsVramAssessed(report) => {
                self.ai_models_vram = Some(report);
                EventOutcome::Handled
            }
            CoreEvent::AiModelWeightsDeduped(report) => {
                let cloned = report.cloned_files.to_string();
                let saved = crate::components::widgets::format_bytes_for(
                    self.language,
                    report.reclaimed_bytes,
                );
                self.set_banner(
                    StatusLevel::Success,
                    tr_fmt(
                        self.language,
                        "tui_m.ai.dedupe_done",
                        &[("cloned", &cloned), ("saved", &saved)],
                    ),
                );
                self.last_ai_dedupe_report = Some(*report);
                EventOutcome::Handled
            }
            CoreEvent::AgentQuotasEvaluated(report) => {
                if report.violations.is_empty() && self.active_tab == TabId::Agents {
                    self.set_banner_only(
                        StatusLevel::Info,
                        tr(self.language, "tui_m.quota.title").to_string(),
                    );
                }
                self.agent_quotas = Some(report);
                EventOutcome::Handled
            }
            CoreEvent::DiskForecastReady(report) => {
                self.finish_busy(BusyOp::DiskForecast);
                if let (Some(mount), Some(days)) =
                    (&report.soonest_exhaustion_mount, report.min_days_remaining)
                {
                    self.set_banner_only(
                        if days <= 7.0 {
                            StatusLevel::Warning
                        } else {
                            StatusLevel::Info
                        },
                        tr_fmt(
                            self.language,
                            "tui_m.forecast.soonest",
                            &[("mount", mount), ("days", &format!("{days:.1}"))],
                        ),
                    );
                }
                self.disk_forecast = Some(*report);
                EventOutcome::Handled
            }
            CoreEvent::StoragePoolsInspected(report) => {
                self.finish_busy(BusyOp::StoragePools);
                self.pool_health = Some(*report);
                EventOutcome::Handled
            }
            CoreEvent::NixGcRootsInspected(report) => {
                self.finish_busy(BusyOp::NixGcRoots);
                self.nix_gc_roots = Some(*report);
                self.mark_dirty_and_clamp_selections();
                EventOutcome::Handled
            }
            CoreEvent::FleetStatusReady(report) => {
                self.finish_busy(BusyOp::FleetStatus);
                self.set_banner_only(
                    if report.unreachable_hosts > 0 {
                        StatusLevel::Warning
                    } else {
                        StatusLevel::Info
                    },
                    tr_fmt(
                        self.language,
                        "tui_m.fleet.summary",
                        &[
                            ("reachable", &report.reachable_hosts.to_string()),
                            ("total", &report.total_hosts.to_string()),
                            ("json", &report.structured_json_hosts.to_string()),
                            ("agentless", &report.agentless_fallback_hosts.to_string()),
                        ],
                    ),
                );
                self.fleet_status = Some(*report);
                EventOutcome::Handled
            }
            CoreEvent::FleetProposalsReady(report) => {
                self.finish_busy(BusyOp::FleetProposals);
                self.set_banner_only(
                    StatusLevel::Info,
                    tr_fmt(
                        self.language,
                        "tui_m.fleet.proposals_title",
                        &[("count", &report.proposals.len().to_string())],
                    ),
                );
                self.fleet_proposals = Some(*report);
                EventOutcome::Handled
            }
            CoreEvent::PolicyEnvelopesListed(report) => {
                let mode_str = tr(
                    self.language,
                    if report.active_autonomous_enabled {
                        "tui_m.envelope.mode_autonomous"
                    } else {
                        "tui_m.envelope.mode_propose_only"
                    },
                );
                self.set_banner_only(
                    StatusLevel::Info,
                    tr_fmt(
                        self.language,
                        "tui_m.envelope.listed_status",
                        &[
                            ("count", &report.envelopes.len().to_string()),
                            ("mode", mode_str),
                        ],
                    ),
                );
                if self.policy_envelope_selected >= report.envelopes.len() {
                    self.policy_envelope_selected = report.envelopes.len().saturating_sub(1);
                }
                self.policy_envelopes = Some(*report);
                EventOutcome::Handled
            }
            CoreEvent::PolicyEnvelopeDryRunReady(report) => {
                let rem = crate::components::widgets::format_bytes_for(
                    self.language,
                    report.remaining_budget_bytes,
                );
                self.set_banner(
                    if report.all_invariants_passed {
                        StatusLevel::Success
                    } else {
                        StatusLevel::Warning
                    },
                    tr_fmt(
                        self.language,
                        "tui_m.envelope.dry_run_status",
                        &[
                            ("id", &report.envelope_id),
                            ("eligible", &report.eligible_count.to_string()),
                            ("candidates", &report.candidate_count.to_string()),
                            ("remaining", &rem),
                        ],
                    ),
                );
                self.last_policy_envelope_eval = Some(*report);
                EventOutcome::Handled
            }
            CoreEvent::PolicyEnvelopeRevoked { envelope_id } => {
                if let Some(list) = &mut self.policy_envelopes {
                    for env in &mut list.envelopes {
                        if env.envelope_id == envelope_id {
                            env.revoked = true;
                            env.status = broomie_core::PolicyEnvelopeStatus::Revoked;
                        }
                    }
                    list.active_autonomous_enabled = list
                        .envelopes
                        .iter()
                        .any(|e| e.status == broomie_core::PolicyEnvelopeStatus::Active);
                }
                self.set_banner(
                    StatusLevel::Info,
                    tr_fmt(
                        self.language,
                        "tui_m.envelope.revoked_status",
                        &[("id", &envelope_id)],
                    ),
                );
                EventOutcome::Handled
            }
            CoreEvent::ProcessDetailReady(detail) => {
                if self.selected_process_pid.is_none()
                    || self.selected_process_pid == Some(detail.pid)
                {
                    self.selected_process_pid = Some(detail.pid);
                    if self.selected_process_cpu_history.is_empty() {
                        self.selected_process_cpu_history
                            .push_back(detail.cpu_percent.round().max(0.0) as u64);
                        self.selected_process_ram_history
                            .push_back((detail.mem_bytes / (1024 * 1024)).max(1));
                    }
                    self.selected_process_detail = Some(*detail);
                }
                EventOutcome::Handled
            }
            CoreEvent::ProcessQuitResult {
                pid: _,
                force: _,
                succeeded,
                message,
            } => {
                self.finish_busy(crate::app::state::BusyOp::QuitProcess);
                self.set_banner(
                    if succeeded {
                        StatusLevel::Success
                    } else {
                        StatusLevel::Error
                    },
                    message,
                );
                EventOutcome::Handled
            }
            CoreEvent::MonitorSnapshotExported {
                path,
                format,
                bytes_written,
            } => {
                self.finish_busy(crate::app::state::BusyOp::ExportMonitorSnapshot);
                let fmt_str = match format {
                    broomie_core::MonitorExportFormat::Json => "JSON",
                    broomie_core::MonitorExportFormat::Markdown => "Markdown",
                };
                let size_str =
                    crate::components::widgets::format_bytes_for(self.language, bytes_written);
                let path_str = path.display().to_string();
                self.last_monitor_snapshot_export = Some((path, format, bytes_written));
                self.set_banner(
                    StatusLevel::Success,
                    tr_fmt(
                        self.language,
                        "monitor.export_success",
                        &[
                            ("format", fmt_str),
                            ("size", &size_str),
                            ("path", &path_str),
                        ],
                    ),
                );
                EventOutcome::Handled
            }
            other => EventOutcome::Unhandled(Box::new(other)),
        }
    }

    /// Reads `snapshot_ref` links from `telemetry.db` for the latest audit ledger entries.
    pub fn hydrate_audit_snapshot_refs_from_storage(&mut self) {
        let db_path = self.paths.broomie_telemetry_db();
        if let Ok(Some(db)) = StorageDb::open_read_only(&db_path)
            && let Ok(entries) = db.list_audit_ledger_entries(100)
        {
            self.apply_m3_audit_ledger_entries(&entries);
        }
    }

    pub fn apply_m3_audit_ledger_entries(&mut self, entries: &[AuditLedgerEntry]) {
        self.audit_snapshot_refs.clear();
        for entry in entries {
            if let Some(id) = entry.record.id
                && let Some(raw) = entry.snapshot_ref.as_deref()
                && let Ok(snap) = serde_json::from_str::<SnapshotRef>(raw)
            {
                self.audit_snapshot_refs.insert(id, snap);
            }
        }
    }
}
