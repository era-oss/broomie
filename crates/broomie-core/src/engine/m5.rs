use broomie_cleaners::{
    CleanItem, CleanMethod, RiskLevel, ScanContext, ScanFilter, merge_whitelist_excludes,
};
use broomie_monitor::AlertSeverity;
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::{DeletionMode, ScanProfile};
use crate::error::BroomieError;
use crate::events::CoreEvent;
use crate::plan::build_cleanup_plan;
use crate::policy_envelope::{
    PolicyEnvelopeDraft, PolicyEnvelopeEvalReport, PolicyEnvelopeTickOutcome,
    evaluate_and_apply_policy_envelope_with, inspect_policy_envelopes,
    load_active_signed_envelopes, load_policy_envelope_file, policy_envelope_file_path,
    revoke_policy_envelope, sign_and_save_policy_envelope,
};
use crate::proposal::{
    PROPOSAL_DEFAULT_TTL_SECS, build_signed_cleanup_proposal, proposal_to_storage_record,
};

use super::RealCoreBackend;

const ENVELOPE_DEFAULT_PROPOSE_SOURCE: &str = "policy_envelope_default_propose";

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

impl RealCoreBackend {
    async fn scan_non_elevated_envelope_candidates(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, BroomieError> {
        let cfg = self.read_config();
        let effective_excludes = merge_whitelist_excludes(&self.paths, &cfg.excludes);
        let filter = ScanFilter {
            categories: None,
            only_ids: None,
            include_elevation_locked: false,
        };
        let ctx = ScanContext {
            profile: &self.profile,
            paths: &self.paths,
            inspector: self.inspector.as_ref(),
            idle_days_threshold: cfg.idle_days,
            excludes: &effective_excludes,
            whitelist_domains: &cfg.whitelist_domains,
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };
        Ok(self.registry.scan_all(&ctx, &filter, cancel).await?)
    }

    pub(in crate::engine) async fn cmd_inspect_policy_envelopes(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let storage = self.storage_arc();
        let report = tokio::task::spawn_blocking(move || {
            inspect_policy_envelopes(&paths, storage.as_deref())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("inspect policy envelopes join error: {e}")))??;
        Self::emit(&events, CoreEvent::PolicyEnvelopesListed(Box::new(report))).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_sign_policy_envelope(
        &self,
        draft: PolicyEnvelopeDraft,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let signed =
            tokio::task::spawn_blocking(move || sign_and_save_policy_envelope(&paths, &draft))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("sign policy envelope join error: {e}"))
                })??;
        Self::emit(&events, CoreEvent::PolicyEnvelopeSigned(Box::new(signed))).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_evaluate_policy_envelope_dry_run(
        &self,
        envelope_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let env_path = policy_envelope_file_path(&paths, &envelope_id)?;
        let envelope = tokio::task::spawn_blocking(move || load_policy_envelope_file(&env_path))
            .await
            .map_err(|e| BroomieError::Other(format!("load policy envelope join error: {e}")))??;

        let candidates = self.scan_non_elevated_envelope_candidates(&cancel).await?;
        let guard = self.guard.clone();
        let pm_guard = self.pre_mutation_guard();
        let inspector = self.inspector.clone();
        let storage = self.storage_arc();
        let cancel_bg = cancel.clone();

        let report = tokio::task::spawn_blocking(move || {
            evaluate_and_apply_policy_envelope_with(
                &paths,
                &guard,
                &pm_guard,
                inspector.as_ref(),
                storage.as_deref(),
                &envelope,
                &candidates,
                true,
                Utc::now(),
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("evaluate policy envelope dry-run join error: {e}"))
        })??;

        Self::emit(
            &events,
            CoreEvent::PolicyEnvelopeDryRunReady(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_revoke_policy_envelope(
        &self,
        envelope_id: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let revoked_id =
            tokio::task::spawn_blocking(move || revoke_policy_envelope(&paths, &envelope_id))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("revoke policy envelope join error: {e}"))
                })??;
        Self::emit(
            &events,
            CoreEvent::PolicyEnvelopeRevoked {
                envelope_id: revoked_id,
            },
        )
        .await;
        Ok(())
    }

    /// Decision #9 headless daemon policy-envelope tick:
    /// - If NO valid active signed envelope exists -> **Propose & Notify** only (0 automatic deletions).
    /// - If 1+ valid active signed envelopes exist -> run `evaluate_and_apply_policy_envelope_with`
    ///   enforcing all 6 fail-closed hard invariants and pushing a post-run notification.
    pub async fn run_m5_policy_envelope_tick(
        &self,
    ) -> Result<PolicyEnvelopeTickOutcome, BroomieError> {
        if self.read_only {
            return Ok(PolicyEnvelopeTickOutcome::ProposeAndNotifyOnly {
                candidate_count: 0,
                proposal_uri: None,
            });
        }

        let paths_for_load = self.paths.clone();
        let active_envelopes = tokio::task::spawn_blocking(move || {
            load_active_signed_envelopes(&paths_for_load, Utc::now())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("load policy envelopes join error: {e}")))??;

        let cancel = CancellationToken::new();
        let candidates = self.scan_non_elevated_envelope_candidates(&cancel).await?;

        if active_envelopes.is_empty() {
            // Default Decision #9 invariant: strictly Propose & Notify (0 auto-deletions).
            let safe_candidates: Vec<CleanItem> = candidates
                .into_iter()
                .filter(|item| {
                    item.risk == RiskLevel::Safe
                        && item.selected_by_default
                        && item.requires_elevation.is_none()
                        && matches!(item.method, CleanMethod::FileDelete)
                })
                .collect();
            let candidate_count = safe_candidates.len();
            if safe_candidates.is_empty() {
                return Ok(PolicyEnvelopeTickOutcome::ProposeAndNotifyOnly {
                    candidate_count: 0,
                    proposal_uri: None,
                });
            }

            let plan =
                build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, safe_candidates)?;
            let total_bytes = plan.selected_bytes;
            let paths = self.paths.clone();
            let storage = self.storage_arc();

            let maybe_proposal = tokio::task::spawn_blocking(
                move || -> Result<Option<crate::proposal::SignedCleanupProposal>, BroomieError> {
                    if let Some(ref db) = storage
                        && let Ok(existing) = db.list_signed_cleanup_proposals(25)
                        && existing.iter().any(|rec| {
                            rec.status == "pending"
                                && rec.source_tool == ENVELOPE_DEFAULT_PROPOSE_SOURCE
                        })
                    {
                        return Ok(None);
                    }
                    let summary = format!(
                        "Headless Propose & Notify: {candidate_count} Safe cleanup candidate(s) totaling {} (0 bytes auto-deleted; no active Policy Envelope)",
                        format_bytes_human(total_bytes)
                    );
                    let prop = build_signed_cleanup_proposal(
                        &paths,
                        plan,
                        DeletionMode::Trash,
                        ENVELOPE_DEFAULT_PROPOSE_SOURCE,
                        summary,
                        PROPOSAL_DEFAULT_TTL_SECS,
                    )?;
                    if let Some(ref db) = storage {
                        let rec = proposal_to_storage_record(&prop, "pending")?;
                        db.upsert_signed_cleanup_proposal(&rec)?;
                    }
                    Ok(Some(prop))
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("propose tick join error: {e}")))??;

            let proposal_uri = maybe_proposal.as_ref().map(|p| p.uri.clone());
            if let Some(prop) = maybe_proposal {
                let message = format!(
                    "{} Proposal: {} (review via `broomie plan verify` and apply via `broomie plan apply`).",
                    prop.summary, prop.uri
                );
                self.dispatch_core_alert_with_options(
                    "Policy Envelope Default: Cleanup Proposal Ready".to_string(),
                    message,
                    AlertSeverity::Info,
                    "policy_envelope_default",
                    vec![
                        "two_tier_proposal".to_string(),
                        "propose_and_notify".to_string(),
                    ],
                    false,
                );
            }

            return Ok(PolicyEnvelopeTickOutcome::ProposeAndNotifyOnly {
                candidate_count,
                proposal_uri,
            });
        }

        // Bounded autonomous execution under active, verified SignedPolicyEnvelope(s).
        let mut reports: Vec<PolicyEnvelopeEvalReport> = Vec::with_capacity(active_envelopes.len());
        for envelope in active_envelopes {
            let paths = self.paths.clone();
            let guard = self.guard.clone();
            let pm_guard = self.pre_mutation_guard();
            let inspector = self.inspector.clone();
            let storage = self.storage_arc();
            let candidates_cloned = candidates.clone();
            let cancel_bg = cancel.clone();

            let mut report = tokio::task::spawn_blocking(move || {
                evaluate_and_apply_policy_envelope_with(
                    &paths,
                    &guard,
                    &pm_guard,
                    inspector.as_ref(),
                    storage.as_deref(),
                    &envelope,
                    &candidates_cloned,
                    false,
                    Utc::now(),
                    &cancel_bg,
                )
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("autonomous envelope tick join error: {e}"))
            })??;

            if report.applied_count > 0 {
                let session_ref = report
                    .audit_session_id
                    .as_deref()
                    .unwrap_or("unknown-session");
                let summary_msg = format!(
                    "Policy envelope '{}' autonomously moved {} Safe item(s) ({}) to Trash (remaining daily budget: {}, audit session: {}).",
                    report.envelope_id,
                    report.applied_count,
                    format_bytes_human(report.reclaimed_this_run_bytes),
                    format_bytes_human(report.remaining_budget_bytes),
                    session_ref,
                );
                self.dispatch_core_alert_with_options(
                    "Policy Envelope Autonomous Clean Completed".to_string(),
                    summary_msg,
                    AlertSeverity::Info,
                    "policy_envelope_runner",
                    vec![
                        "policy_envelope".to_string(),
                        "autonomous_clean".to_string(),
                    ],
                    false,
                );
                report.notification_sent = true;
            }
            reports.push(report);
        }

        Ok(PolicyEnvelopeTickOutcome::AutonomousExecuted { reports })
    }
}
