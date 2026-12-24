//! Background tray notification policy, cooldown/deduplication state, and native OS
//! [`DesktopNotification`] builders for minimized/hidden GUI windows.

use std::collections::{BTreeSet, HashMap};

use broomie_core::monitor::{
    SmartHealthGrade, TriggerActionKind, TriggerAlertEvent, TriggerMetric,
};
use broomie_core::platform::notifications::{DesktopNotification, NotificationUrgency};
use broomie_core::storage::SentinelEventRecord;
use broomie_core::{BackgroundJobInfo, BackgroundJobState, BroomieConfig, CoreEvent, Language};
use broomie_i18n::{tr, tr_fmt};

/// Default per-category/per-rule cooldown window between native desktop notifications.
pub const DEFAULT_NOTIFICATION_COOLDOWN_SECS: u64 = 120;
/// Maximum retained event dedup keys in [`TrayNotificationTracker`].
const MAX_SEEN_EVENT_KEYS: usize = 512;

/// Policy context governing whether a native OS notification should be dispatched.
#[derive(Debug, Clone, Copy)]
pub struct NotificationPolicyContext<'a> {
    pub window_visible: bool,
    pub tray_notifications_enabled: bool,
    pub config: &'a BroomieConfig,
    pub lang: Language,
}

impl<'a> NotificationPolicyContext<'a> {
    /// Returns `true` when window visibility and user preferences permit dispatching a notification
    /// of the given `urgency`.
    #[must_use]
    pub fn permits(self, urgency: NotificationUrgency, is_network_event: bool) -> bool {
        if self.window_visible || !self.tray_notifications_enabled {
            return false;
        }
        if self.config.network_silent_mode
            && (is_network_event || urgency != NotificationUrgency::Critical)
        {
            return false;
        }
        true
    }
}

/// Bounded cooldown + deduplication state for native OS tray notifications.
#[derive(Debug, Clone)]
pub struct TrayNotificationTracker {
    cooldown_secs: u64,
    last_sent_by_bucket: HashMap<String, u64>,
    seen_alert_ids: BTreeSet<String>,
    seen_sentinel_keys: BTreeSet<String>,
    seen_terminal_job_ids: BTreeSet<String>,
    jobs_baseline_seeded: bool,
}

impl Default for TrayNotificationTracker {
    fn default() -> Self {
        Self::new(DEFAULT_NOTIFICATION_COOLDOWN_SECS)
    }
}

impl TrayNotificationTracker {
    /// Creates a new tracker enforcing `cooldown_secs` between repeated notifications per bucket.
    #[must_use]
    pub fn new(cooldown_secs: u64) -> Self {
        Self {
            cooldown_secs,
            last_sent_by_bucket: HashMap::new(),
            seen_alert_ids: BTreeSet::new(),
            seen_sentinel_keys: BTreeSet::new(),
            seen_terminal_job_ids: BTreeSet::new(),
            jobs_baseline_seeded: false,
        }
    }

    fn insert_bounded(set: &mut BTreeSet<String>, key: String) -> bool {
        if !set.insert(key) {
            return false;
        }
        while set.len() > MAX_SEEN_EVENT_KEYS {
            if let Some(oldest) = set.iter().next().cloned() {
                set.remove(&oldest);
            } else {
                break;
            }
        }
        true
    }

    fn check_and_mark_cooldown(&mut self, bucket: &str, now_secs: u64) -> bool {
        if let Some(&last_secs) = self.last_sent_by_bucket.get(bucket)
            && now_secs.saturating_sub(last_secs) < self.cooldown_secs
        {
            return false;
        }
        self.last_sent_by_bucket
            .insert(bucket.to_string(), now_secs);
        true
    }

    /// Evaluates an incoming [`CoreEvent`] and returns native OS notifications that should be
    /// surfaced while the GUI window is minimized/hidden in the tray.
    ///
    /// Seen event keys are always recorded even when the window is visible so historical findings
    /// never replay immediately upon minimizing to tray.
    pub fn collect_for_event(
        &mut self,
        event: &CoreEvent,
        ctx: NotificationPolicyContext<'_>,
        now_secs: u64,
    ) -> Vec<DesktopNotification> {
        let mut out = Vec::new();
        match event {
            CoreEvent::TriggersEvaluated(alerts) => {
                for alert in alerts {
                    if !Self::insert_bounded(&mut self.seen_alert_ids, alert.id.clone()) {
                        continue;
                    }
                    let Some((urgency, is_network)) = classify_trigger_alert(alert) else {
                        continue;
                    };
                    if !ctx.permits(urgency, is_network) {
                        continue;
                    }
                    let bucket = format!("trigger:{}", alert.rule_id);
                    if !self.check_and_mark_cooldown(&bucket, now_secs) {
                        continue;
                    }
                    let title = format!("{}: {}", tr(ctx.lang, "triggers.title"), alert.title);
                    out.push(
                        DesktopNotification::new(title, alert.detail.clone()).with_urgency(urgency),
                    );
                }
            }
            CoreEvent::SentinelEventsReady(events) => {
                for ev in events {
                    let key = sentinel_dedup_key(ev);
                    if !Self::insert_bounded(&mut self.seen_sentinel_keys, key) {
                        continue;
                    }
                    if ev.acknowledged {
                        continue;
                    }
                    let Some(urgency) = classify_sentinel_urgency(ev) else {
                        continue;
                    };
                    if !ctx.permits(urgency, false) {
                        continue;
                    }
                    let bucket = format!("sentinel:{}:{}", ev.app_name, ev.event_kind);
                    if !self.check_and_mark_cooldown(&bucket, now_secs) {
                        continue;
                    }
                    let title = format!(
                        "{}: {} ({})",
                        tr(ctx.lang, "toast.source.sentinel"),
                        ev.app_name,
                        ev.event_kind
                    );
                    let body = broomie_i18n::tr_plural_fmt(
                        ctx.lang,
                        "gui_p.sentinel_notif_body",
                        usize::try_from(ev.remnant_count).unwrap_or(usize::MAX),
                        &[
                            ("path", &ev.trigger_path),
                            (
                                "bytes",
                                &super::format_bytes_localized(ctx.lang, ev.remnant_bytes),
                            ),
                        ],
                    );
                    out.push(DesktopNotification::new(title, body).with_urgency(urgency));
                }
            }
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } => {
                if previous_grade == new_grade
                    || !matches!(
                        new_grade,
                        SmartHealthGrade::Warning | SmartHealthGrade::Failing
                    )
                {
                    return out;
                }
                if !ctx.permits(NotificationUrgency::Critical, false) {
                    return out;
                }
                let bucket = format!("smart:{device_id}:{new_grade:?}");
                if !self.check_and_mark_cooldown(&bucket, now_secs) {
                    return out;
                }
                let grade_s = match new_grade {
                    SmartHealthGrade::Warning => tr(ctx.lang, "smart.warning"),
                    SmartHealthGrade::Failing => tr(ctx.lang, "smart.failing"),
                    SmartHealthGrade::Healthy | SmartHealthGrade::Unknown => return out,
                };
                let title = tr_fmt(
                    ctx.lang,
                    "evac.alert_banner",
                    &[("device", device_id), ("grade", grade_s)],
                );
                let body = if reasons.is_empty() {
                    format!("{device_id}: {grade_s}")
                } else {
                    reasons.join("; ")
                };
                out.push(
                    DesktopNotification::new(title, body)
                        .with_urgency(NotificationUrgency::Critical),
                );
            }
            _ => {}
        }
        out
    }

    /// Evaluates freshly polled daemon [`BackgroundJobInfo`] entries against `prev_jobs` and emits
    /// notifications for newly finished/failed detached jobs while the window is hidden.
    pub fn collect_for_background_jobs(
        &mut self,
        prev_jobs: &[BackgroundJobInfo],
        next_jobs: &[BackgroundJobInfo],
        ctx: NotificationPolicyContext<'_>,
        now_secs: u64,
    ) -> Vec<DesktopNotification> {
        let mut out = Vec::new();
        let has_prev_running = prev_jobs
            .iter()
            .any(|j| j.state == BackgroundJobState::Running);

        if !self.jobs_baseline_seeded && !has_prev_running {
            for job in next_jobs {
                if job.state != BackgroundJobState::Running {
                    Self::insert_bounded(&mut self.seen_terminal_job_ids, job.job_id.clone());
                }
            }
            self.jobs_baseline_seeded = true;
            return out;
        }
        self.jobs_baseline_seeded = true;

        for job in next_jobs {
            if job.state == BackgroundJobState::Running {
                continue;
            }
            let transitioned_from_running = prev_jobs
                .iter()
                .any(|p| p.job_id == job.job_id && p.state == BackgroundJobState::Running);
            let newly_seen =
                Self::insert_bounded(&mut self.seen_terminal_job_ids, job.job_id.clone());
            if !transitioned_from_running && !newly_seen {
                continue;
            }
            let (status_key, urgency) = match job.state {
                BackgroundJobState::Completed => {
                    ("jobs.status_completed", NotificationUrgency::Normal)
                }
                BackgroundJobState::Failed => ("jobs.status_failed", NotificationUrgency::Critical),
                BackgroundJobState::Cancelled => {
                    ("jobs.status_cancelled", NotificationUrgency::Normal)
                }
                BackgroundJobState::Running => continue,
            };
            if !ctx.permits(urgency, false) {
                continue;
            }
            let bucket = format!("job:{}", job.job_id);
            if !self.check_and_mark_cooldown(&bucket, now_secs) {
                continue;
            }
            let label = if job.label.trim().is_empty() {
                job.job_id.as_str()
            } else {
                job.label.as_str()
            };
            let status_lbl = tr(ctx.lang, status_key);
            let title = format!("{}: {label}", tr(ctx.lang, "jobs.daemon_jobs_title"));
            let body = match &job.error {
                Some(err) if !err.trim().is_empty() => format!("{status_lbl} — {err}"),
                _ => format!(
                    "{status_lbl} ({} {})",
                    job.event_count,
                    tr(ctx.lang, "jobs.events_suffix")
                ),
            };
            out.push(DesktopNotification::new(title, body).with_urgency(urgency));
        }

        out
    }

    /// Evaluates menu bar metric thresholds against the latest sample using cooldown deduplication.
    pub fn collect_for_menubar_alerts(
        &mut self,
        alerts: &[broomie_core::MenuBarThresholdAlert],
        ctx: NotificationPolicyContext<'_>,
        now_secs: u64,
    ) -> Vec<DesktopNotification> {
        let mut out = Vec::new();
        for alert in alerts {
            let urgency = if alert.is_critical {
                NotificationUrgency::Critical
            } else {
                NotificationUrgency::Normal
            };
            if !ctx.permits(urgency, false) {
                continue;
            }
            if !self.check_and_mark_cooldown(&alert.dedup_key, now_secs) {
                continue;
            }
            out.push(
                DesktopNotification::new(
                    format!("Broomie · {}", alert.label),
                    format!(
                        "{} (threshold {})",
                        alert.current_value, alert.threshold_value
                    ),
                )
                .with_urgency(urgency),
            );
        }
        out
    }
}

fn classify_trigger_alert(alert: &TriggerAlertEvent) -> Option<(NotificationUrgency, bool)> {
    match alert.metric {
        TriggerMetric::SmartDegraded
        | TriggerMetric::NvmeTempCelsius
        | TriggerMetric::CpuTempCelsius
        | TriggerMetric::DiskFreeGib => Some((NotificationUrgency::Critical, false)),
        TriggerMetric::RamPercent | TriggerMetric::SwapPercent => {
            Some((NotificationUrgency::Normal, false))
        }
        TriggerMetric::PublicIpChanged => (alert.action_kind == TriggerActionKind::OsNotification)
            .then_some((NotificationUrgency::Normal, true)),
        TriggerMetric::CpuPercent
        | TriggerMetric::BatteryPercent
        | TriggerMetric::BackupStaleHours
        | TriggerMetric::DiskDaysRemaining
        | TriggerMetric::IdleLlmVramPressurePercent => (alert.action_kind
            == TriggerActionKind::OsNotification)
            .then_some((NotificationUrgency::Normal, false)),
    }
}

fn classify_sentinel_urgency(ev: &SentinelEventRecord) -> Option<NotificationUrgency> {
    let kind_lower = ev.event_kind.to_ascii_lowercase();
    let high_kind = kind_lower.contains("critical")
        || kind_lower.contains("drift")
        || kind_lower.contains("tamper")
        || kind_lower.contains("orphan")
        || kind_lower.contains("remnant")
        || kind_lower.contains("uninstall");
    if ev.remnant_bytes >= 100 * 1024 * 1024
        || kind_lower.contains("critical")
        || kind_lower.contains("tamper")
    {
        Some(NotificationUrgency::Critical)
    } else if high_kind || ev.remnant_count > 0 || ev.remnant_bytes >= 1024 * 1024 {
        Some(NotificationUrgency::Normal)
    } else {
        None
    }
}

fn sentinel_dedup_key(ev: &SentinelEventRecord) -> String {
    match ev.id {
        Some(id) => format!("id:{id}"),
        None => format!(
            "anon:{}:{}:{}",
            ev.captured_at.timestamp_millis(),
            ev.app_name,
            ev.trigger_path
        ),
    }
}

/// Returns current UNIX epoch seconds (`0` fallback if system clock precedes UNIX epoch).
#[must_use]
pub fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use broomie_core::monitor::{TriggerActionKind, TriggerComparator};
    use chrono::Utc;

    use super::*;

    fn trigger_alert(id: &str, rule_id: &str, metric: TriggerMetric) -> TriggerAlertEvent {
        TriggerAlertEvent {
            id: id.to_string(),
            rule_id: rule_id.to_string(),
            rule_name: "Critical Rule".to_string(),
            metric,
            comparator: TriggerComparator::Gt,
            observed_value: 95.0,
            threshold_value: 85.0,
            action_kind: TriggerActionKind::OsNotification,
            action_target: None,
            triggered_at: Utc::now(),
            title: "Threshold exceeded".to_string(),
            detail: "Observed 95.0 > 85.0".to_string(),
        }
    }

    #[test]
    fn suppresses_notifications_when_visible_or_muted_and_dedups_historical() {
        let mut tracker = TrayNotificationTracker::new(120);
        let cfg = BroomieConfig::default();
        let visible_ctx = NotificationPolicyContext {
            window_visible: true,
            tray_notifications_enabled: true,
            config: &cfg,
            lang: Language::En,
        };
        let alert = trigger_alert("a1", "r1", TriggerMetric::NvmeTempCelsius);
        assert!(
            tracker
                .collect_for_event(
                    &CoreEvent::TriggersEvaluated(vec![alert.clone()]),
                    visible_ctx,
                    1_000
                )
                .is_empty(),
            "visible window must suppress OS notification"
        );

        let hidden_ctx = NotificationPolicyContext {
            window_visible: false,
            tray_notifications_enabled: true,
            config: &cfg,
            lang: Language::En,
        };
        assert!(
            tracker
                .collect_for_event(
                    &CoreEvent::TriggersEvaluated(vec![alert]),
                    hidden_ctx,
                    1_010
                )
                .is_empty(),
            "alert already seen while window was visible must not replay after hiding"
        );

        let muted_ctx = NotificationPolicyContext {
            window_visible: false,
            tray_notifications_enabled: false,
            config: &cfg,
            lang: Language::En,
        };
        let alert2 = trigger_alert("a2", "r2", TriggerMetric::SmartDegraded);
        assert!(
            tracker
                .collect_for_event(
                    &CoreEvent::TriggersEvaluated(vec![alert2]),
                    muted_ctx,
                    1_020
                )
                .is_empty(),
            "explicit opt-out must suppress OS notifications"
        );
    }

    #[test]
    fn enforces_cooldown_and_silent_mode_policy() {
        let mut tracker = TrayNotificationTracker::new(60);
        let cfg = BroomieConfig {
            network_silent_mode: true,
            ..Default::default()
        };
        let silent_ctx = NotificationPolicyContext {
            window_visible: false,
            tray_notifications_enabled: true,
            config: &cfg,
            lang: Language::En,
        };

        // Non-critical PublicIp trigger suppressed in silent focus mode.
        let net_alert = trigger_alert("net1", "rule-net", TriggerMetric::PublicIpChanged);
        assert!(
            tracker
                .collect_for_event(
                    &CoreEvent::TriggersEvaluated(vec![net_alert]),
                    silent_ctx,
                    100
                )
                .is_empty()
        );

        // Critical thermal alert still passes in silent focus mode, with cooldown respected.
        let thermal1 = trigger_alert("t1", "rule-temp", TriggerMetric::CpuTempCelsius);
        let thermal2 = trigger_alert("t2", "rule-temp", TriggerMetric::CpuTempCelsius);
        let thermal3 = trigger_alert("t3", "rule-temp", TriggerMetric::CpuTempCelsius);

        let first = tracker.collect_for_event(
            &CoreEvent::TriggersEvaluated(vec![thermal1]),
            silent_ctx,
            200,
        );
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].urgency, NotificationUrgency::Critical);

        // Inside 60s cooldown -> suppressed.
        let inside_cooldown = tracker.collect_for_event(
            &CoreEvent::TriggersEvaluated(vec![thermal2]),
            silent_ctx,
            230,
        );
        assert!(inside_cooldown.is_empty());

        // Past 60s cooldown -> fires again.
        let past_cooldown = tracker.collect_for_event(
            &CoreEvent::TriggersEvaluated(vec![thermal3]),
            silent_ctx,
            265,
        );
        assert_eq!(past_cooldown.len(), 1);
    }

    #[test]
    fn emits_notifications_for_smart_sentinel_and_finished_daemon_jobs() {
        let mut tracker = TrayNotificationTracker::new(60);
        let cfg = BroomieConfig::default();
        let ctx = NotificationPolicyContext {
            window_visible: false,
            tray_notifications_enabled: true,
            config: &cfg,
            lang: Language::En,
        };

        // 1. SMART pre-fail warning
        let smart_ev = CoreEvent::SmartFailureTransitionAlert {
            device_id: "disk0".to_string(),
            previous_grade: SmartHealthGrade::Healthy,
            new_grade: SmartHealthGrade::Warning,
            reasons: vec!["Reallocated sectors climbing".to_string()],
        };
        let smart_notifs = tracker.collect_for_event(&smart_ev, ctx, 500);
        assert_eq!(smart_notifs.len(), 1);
        assert_eq!(smart_notifs[0].urgency, NotificationUrgency::Critical);

        // 2. Sentinel finding (only unacknowledged, once)
        let sent_ev = CoreEvent::SentinelEventsReady(vec![SentinelEventRecord {
            id: Some(42),
            captured_at: Utc::now(),
            app_name: "TestApp".to_string(),
            trigger_path: "/Applications/TestApp.app".to_string(),
            event_kind: "app_uninstalled_remnants".to_string(),
            remnant_count: 3,
            remnant_bytes: 20 * 1024 * 1024,
            detail_json: "{}".to_string(),
            acknowledged: false,
        }]);
        let sent_notifs = tracker.collect_for_event(&sent_ev, ctx, 510);
        assert_eq!(sent_notifs.len(), 1);
        assert!(tracker.collect_for_event(&sent_ev, ctx, 600).is_empty());

        // 3. Detached daemon job Running -> Completed / Failed
        let prev = vec![BackgroundJobInfo {
            job_id: "job-1".to_string(),
            label: "Deep Scan".to_string(),
            state: BackgroundJobState::Running,
            started_at: Utc::now(),
            finished_at: None,
            event_count: 2,
            error: None,
            dedup_key: None,
        }];
        let next = vec![BackgroundJobInfo {
            job_id: "job-1".to_string(),
            label: "Deep Scan".to_string(),
            state: BackgroundJobState::Completed,
            started_at: Utc::now(),
            finished_at: Some(Utc::now()),
            event_count: 14,
            error: None,
            dedup_key: None,
        }];
        let job_notifs = tracker.collect_for_background_jobs(&prev, &next, ctx, 520);
        assert_eq!(job_notifs.len(), 1);
        assert_eq!(job_notifs[0].urgency, NotificationUrgency::Normal);
    }
}
