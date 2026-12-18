//! M3 Wave 3C core event handling for GUI state (updater, BYOK LLM, Track A/B surfaces).

use broomie_core::storage::AuditLedgerEntry;
use broomie_core::{CoreEvent, SnapshotRef};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};

use super::formatting::format_bytes;
use super::{GuiSection, GuiState, GuiToastLevel};

impl GuiState {
    /// Applies M3 Wave 3C core events (rollback, LLM probe/models, audit chain, backups, VRAM, quotas).
    pub(super) fn handle_m3_event(&mut self, event: &CoreEvent) {
        let lang = self.active_lang();
        match event {
            CoreEvent::PreMutationSnapshotRolledBack(outcome) => {
                let id = outcome.snapshot_ref.id.clone();
                let provider = format!("{:?}", outcome.snapshot_ref.provider);
                let message = tr_fmt(
                    lang,
                    "gui_m.pm.rollback_done",
                    &[("id", &id), ("provider", &provider)],
                );
                self.status_message = message.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "gui_m.pm.snapshot_badge").to_string(),
                    message,
                    None,
                );
                self.last_pre_mutation_rollback = Some((**outcome).clone());
                self.busy = false;
            }
            CoreEvent::LlmProfileTested(result) => {
                self.llm_testing = false;
                let profile_id = result.profile_id.clone();
                self.status_message = if result.ok {
                    let mode_str = if result.structured_supported {
                        "JSON"
                    } else {
                        "Prompt"
                    };
                    tr_fmt(
                        lang,
                        "gui_m.llm.probe_ok",
                        &[("ms", &result.latency_ms.to_string()), ("mode", mode_str)],
                    )
                } else {
                    tr_fmt(
                        lang,
                        "gui_m.llm.probe_fail",
                        &[
                            ("ms", &result.latency_ms.to_string()),
                            ("detail", &result.detail),
                        ],
                    )
                };
                self.llm_last_probe = Some((profile_id, (**result).clone()));
            }
            CoreEvent::LlmModelsListed { profile_id, models } => {
                self.llm_testing = false;
                self.llm_models_profile_id = Some(profile_id.clone());
                self.llm_fetched_models = models.clone();
                self.llm_models_error = None;
            }
            CoreEvent::AuditChainVerified(report) => {
                self.status_message = if report.valid {
                    tr_fmt(
                        lang,
                        "gui_m.audit.chain_valid",
                        &[("count", &report.verified_entries.to_string())],
                    )
                } else {
                    let id = report
                        .first_broken_id
                        .map_or_else(|| "?".to_string(), |v| v.to_string());
                    let reason = report.reason.as_deref().unwrap_or("mismatch");
                    tr_fmt(
                        lang,
                        "gui_m.audit.chain_broken",
                        &[("id", &id), ("reason", reason)],
                    )
                };
                self.audit_chain_verification = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::BackupsAudited(report) => {
                self.backup_health = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::AiModelsVramAssessed(report) => {
                self.ai_models_vram = Some(report.clone());
                self.mark_section_loaded(GuiSection::DevCaches);
                self.busy = false;
            }
            CoreEvent::LiveLocalLlmsReady(snapshot) => {
                self.live_local_llms = Some(snapshot.clone());
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.ai.live_llm_summary",
                    &[
                        ("count", &snapshot.models.len().to_string()),
                        ("idle", &snapshot.idle_models_count.to_string()),
                        ("vram", &format_bytes(snapshot.total_resident_vram_bytes)),
                        ("ram", &format_bytes(snapshot.total_resident_ram_bytes)),
                    ],
                );
                self.busy = false;
            }
            CoreEvent::LocalLlmModelUnloaded(outcome) => {
                self.last_llm_unload = Some((**outcome).clone());
                if outcome.unloaded {
                    if let Some(snap) = self.live_local_llms.as_deref_mut() {
                        snap.models.retain(|m| {
                            !(m.runtime == outcome.runtime && m.model_name == outcome.model_name)
                        });
                        snap.total_resident_vram_bytes = snap
                            .models
                            .iter()
                            .filter_map(|m| m.resident_vram_bytes)
                            .fold(0u64, u64::saturating_add);
                        snap.total_resident_ram_bytes = snap
                            .models
                            .iter()
                            .filter_map(|m| m.resident_ram_bytes)
                            .fold(0u64, u64::saturating_add);
                    }
                    let msg = tr_fmt(
                        lang,
                        "gui_m.ai.live_llm_unloaded",
                        &[
                            ("model", &outcome.model_name),
                            ("runtime", outcome.runtime.display_name()),
                        ],
                    );
                    self.status_message = msg.clone();
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "gui_m.ai.live_llm_title").to_string(),
                        msg,
                        None,
                    );
                }
                self.busy = false;
            }
            CoreEvent::AiModelWeightsDeduped(report) => {
                let cloned = report.cloned_files.to_string();
                let saved = format_bytes(report.reclaimed_bytes);
                let message = tr_fmt(
                    lang,
                    "gui_m.ai.dedupe_weights_done",
                    &[("cloned", &cloned), ("saved", &saved)],
                );
                self.last_ai_dedupe_report = Some((**report).clone());
                self.status_message = message.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "gui_m.ai.dedupe_weights_btn").to_string(),
                    message,
                    None,
                );
                self.busy = false;
            }
            CoreEvent::AgentQuotasEvaluated(report) => {
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.quota.violations_count",
                    report.violations.len(),
                    &[],
                );
                self.agent_quotas = Some(report.clone());
                self.mark_section_loaded(GuiSection::Agents);
                self.busy = false;
            }
            CoreEvent::AgentIngestSessionsReady(report) => {
                self.status_message = tr(lang, "agent_ingest.title").to_string();
                self.agent_ingest = Some(report.clone());
                self.mark_section_loaded(GuiSection::Agents);
                self.busy = false;
            }
            CoreEvent::DiskForecastReady(report) => {
                if let (Some(mount), Some(days)) =
                    (&report.soonest_exhaustion_mount, report.min_days_remaining)
                {
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.forecast.soonest",
                        &[("mount", mount), ("days", &format!("{days:.1}"))],
                    );
                }
                self.disk_forecast = Some(report.clone());
                self.mark_section_loaded(GuiSection::Monitor);
                self.busy = false;
            }
            CoreEvent::StoragePoolsInspected(report) => {
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.pools.inspected_count", report.pools.len(), &[]);
                self.pool_health = Some(report.clone());
                self.mark_section_loaded(GuiSection::Monitor);
                self.busy = false;
            }
            CoreEvent::NixGcRootsInspected(report) => {
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.nix.summary",
                    &[
                        ("count", &report.pins.len().to_string()),
                        ("bytes", &format_bytes(report.total_pinned_store_bytes)),
                        ("dangling", &report.dangling_pins.to_string()),
                    ],
                );
                self.nix_gc_roots = Some(report.clone());
                self.mark_section_loaded(GuiSection::DevCaches);
                self.busy = false;
            }
            CoreEvent::FleetStatusReady(report) => {
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.fleet.summary",
                    &[
                        ("reachable", &report.reachable_hosts.to_string()),
                        ("total", &report.total_hosts.to_string()),
                        ("json", &report.structured_json_hosts.to_string()),
                        ("agentless", &report.agentless_fallback_hosts.to_string()),
                    ],
                );
                self.fleet_status = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::FleetProposalsReady(report) => {
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.fleet.proposals_count",
                    report.proposals.len(),
                    &[],
                );
                self.fleet_proposals = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::FleetTargetsImported(report) => {
                let msg = tr_fmt(
                    lang,
                    "gui_m.fleet.import_done",
                    &[
                        ("imported", &report.imported_count.to_string()),
                        ("total", &report.total_hosts.to_string()),
                    ],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "gui_m.fleet.title"),
                    msg,
                    None,
                );
                self.last_fleet_import = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::CommunityRulePackSynced(report) => {
                let msg = tr_fmt(
                    lang,
                    "gui_m.rules_pack.sync_done",
                    &[
                        ("name", &report.manifest.name),
                        ("count", &report.rules_installed.to_string()),
                    ],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    if report.warnings.is_empty() {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "gui_m.rules_pack.title"),
                    msg,
                    None,
                );
                self.last_community_rule_pack_sync = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::PolicyCodeValidated(report) => {
                let msg = if report.valid {
                    tr_fmt(
                        lang,
                        "gui_m.policy_code.valid_ok",
                        &[("path", &report.path.display().to_string())],
                    )
                } else {
                    tr_fmt(
                        lang,
                        "gui_m.policy_code.valid_err",
                        &[("count", &report.errors.len().to_string())],
                    )
                };
                self.status_message = msg.clone();
                self.push_toast(
                    if report.valid {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "gui_m.policy_code.title"),
                    msg,
                    None,
                );
                self.policy_code_validation = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::PolicyCodeDiffed(report) => {
                let msg = tr_fmt(
                    lang,
                    "gui_m.policy_code.diff_done",
                    &[("count", &report.changes.len().to_string())],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "gui_m.policy_code.title"),
                    msg,
                    None,
                );
                self.policy_code_diff = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::PolicyEnvelopeSigned(signed) => {
                let msg = tr_fmt(
                    lang,
                    "gui_m.envelope.signed_status",
                    &[("id", &signed.payload.envelope_id)],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "gui_m.envelope.title"),
                    msg,
                    None,
                );
                self.last_signed_policy_envelope = Some(signed.clone());
                self.busy = false;
            }
            CoreEvent::BackupDrillCompleted(report) => {
                self.status_message = format!(
                    "{}: {} ({}ms)",
                    report.tool.display_name(),
                    report.status,
                    report.rto_ms
                );
                self.last_backup_drill = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::BackupDrillRunsListed(runs) => {
                self.backup_drill_runs = runs.clone();
                self.busy = false;
            }
            CoreEvent::BackupCoverageAudited(report) => {
                self.backup_coverage_audit = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::SmartHistoryReady {
                samples,
                velocities,
                extended,
            } => {
                self.smart_history_samples = samples.clone();
                self.smart_degradation_velocities = velocities.clone();
                self.smart_extended_diagnostics = extended.clone();
                self.busy = false;
            }
            CoreEvent::SmartSurfaceScanReady(report) => {
                self.smart_surface_scan_report = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::SnapshotHistoryReady(report) => {
                self.recovery.snapshot_history_report = Some(report.clone());
                self.busy = false;
            }
            CoreEvent::UnifiedSnapshotDiffReady(report) => {
                self.recovery.unified_snapshot_diff = Some(report.clone());
                self.busy = false;
            }
            _ => {}
        }
    }

    /// Populates `audit_snapshot_refs` from decoded audit ledger entries returned by `StorageDb`.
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

    /// Syncs inline draft strings (`llm_selected_profile_id`, `llm_base_url_draft`, `llm_model_draft`)
    /// from the currently active `LlmConfig` in `settings_draft`.
    pub fn sync_llm_drafts_from_active(&mut self) {
        let active_id = self
            .settings_draft
            .llm
            .active_profile_id
            .clone()
            .or_else(|| {
                self.settings_draft
                    .llm
                    .profiles
                    .first()
                    .map(|p| p.id.clone())
            });
        self.llm_selected_profile_id = active_id.clone();
        if let Some(profile) = active_id
            .as_deref()
            .and_then(|id| self.settings_draft.llm.profile(id))
            .or_else(|| self.settings_draft.llm.profiles.first())
        {
            self.llm_base_url_draft = profile.endpoint.clone();
            self.llm_model_draft = profile.model.clone();
        } else {
            self.llm_base_url_draft.clear();
            self.llm_model_draft.clear();
        }
    }
}
