//! Daemon Pub/Sub push bus.
//!
//! The daemon publishes typed [`DaemonEvent`]s on a bounded `tokio::sync::broadcast` ring.
//! Each subscribed IPC connection owns one receiver plus a forwarder task that filters by the
//! connection's [`DaemonTopicSet`] and writes [`ServerFrame::PushEvent`] frames. Publishing never
//! awaits: a slow client only lags its own receiver, which skips the oldest events and reports
//! the gap through `PushEvent.dropped` (drop-oldest backpressure).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use broomie_analyzer::OutdatedReport;
use broomie_monitor::{
    DiskSmartHealth, HardwareHealthSnapshot, ResourceSnapshot, SmartHealthGrade, TriggerAlertEvent,
};
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::daemon::protocol::{
    AGENT_BURN_DEFAULT_5H_QUOTA_USD, AgentBurnSnapshot, DaemonEvent, DaemonTopic, DaemonTopicSet,
    MAX_PENDING_UPDATE_SAMPLE_NAMES, ServerFrame,
};
use crate::events::CoreEvent;

/// Bounded broadcast ring capacity shared by every subscriber of a [`DaemonEventBus`].
pub const DAEMON_EVENT_BUS_CAPACITY: usize = 256;

const TRIGGER_DEDUP_WINDOW: usize = 64;

/// Broadcast payload: `(sequence number, event)`.
pub type DaemonEventEnvelope = (u64, Arc<DaemonEvent>);

#[derive(Debug, Default)]
struct BurnInputs {
    active_agents: Option<u32>,
    window_hours: u32,
    window_tokens: u64,
    window_usd: f64,
    burn_rate_usd_per_hour: f64,
    has_window: bool,
}

/// Process-wide daemon push bus with per-topic subscriber accounting and retained snapshots.
pub struct DaemonEventBus {
    tx: broadcast::Sender<DaemonEventEnvelope>,
    next_seq: AtomicU64,
    topic_subscribers: [AtomicUsize; DaemonTopic::ALL.len()],
    retained: StdMutex<HashMap<DaemonTopic, DaemonEventEnvelope>>,
    subscribers_changed: Notify,
    burn: StdMutex<BurnInputs>,
    quota_usd_bits: AtomicU64,
    seen_trigger_ids: StdMutex<VecDeque<String>>,
    smart_grades: StdMutex<HashMap<String, &'static str>>,
}

impl std::fmt::Debug for DaemonEventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonEventBus")
            .field("receivers", &self.tx.receiver_count())
            .field("next_seq", &self.next_seq.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for DaemonEventBus {
    fn default() -> Self {
        Self::new(DAEMON_EVENT_BUS_CAPACITY)
    }
}

/// Returns `true` for state-like topics whose latest event is replayed to new subscribers.
#[must_use]
pub const fn is_retained_topic(topic: DaemonTopic) -> bool {
    matches!(
        topic,
        DaemonTopic::AgentBurnUpdate | DaemonTopic::PendingSafeUpdates | DaemonTopic::ResourceTick
    )
}

impl DaemonEventBus {
    /// Creates a bus whose broadcast ring holds at most `capacity` (`>= 1`) undelivered events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _rx) = broadcast::channel(capacity.max(1));
        Self {
            tx,
            next_seq: AtomicU64::new(1),
            topic_subscribers: std::array::from_fn(|_| AtomicUsize::new(0)),
            retained: StdMutex::new(HashMap::new()),
            subscribers_changed: Notify::new(),
            burn: StdMutex::new(BurnInputs::default()),
            quota_usd_bits: AtomicU64::new(AGENT_BURN_DEFAULT_5H_QUOTA_USD.to_bits()),
            seen_trigger_ids: StdMutex::new(VecDeque::new()),
            smart_grades: StdMutex::new(HashMap::new()),
        }
    }

    /// Publishes `event` without awaiting and returns its sequence number.
    pub fn publish(&self, event: DaemonEvent) -> u64 {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let topic = event.topic();
        let envelope = (seq, Arc::new(event));
        if is_retained_topic(topic)
            && let Ok(mut guard) = self.retained.lock()
        {
            guard.insert(topic, envelope.clone());
        }
        // `send` only fails when no receiver exists, which is the normal idle state.
        drop(self.tx.send(envelope));
        seq
    }

    /// Creates a raw broadcast receiver positioned after the latest published event.
    #[must_use]
    pub fn subscribe_raw(&self) -> broadcast::Receiver<DaemonEventEnvelope> {
        self.tx.subscribe()
    }

    /// Number of live broadcast receivers (one per subscribed connection).
    #[must_use]
    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }

    /// Number of connections subscribed to `topic`.
    #[must_use]
    pub fn subscriber_count(&self, topic: DaemonTopic) -> usize {
        self.topic_subscribers[topic.index()].load(Ordering::SeqCst)
    }

    /// Returns `true` when at least one connection subscribes to `topic`.
    #[must_use]
    pub fn has_subscribers(&self, topic: DaemonTopic) -> bool {
        self.subscriber_count(topic) > 0
    }

    /// Returns `true` when any connection subscribes to any topic.
    #[must_use]
    pub fn has_any_subscribers(&self) -> bool {
        DaemonTopic::ALL.iter().any(|t| self.has_subscribers(*t))
    }

    /// Resolves the next time per-topic subscriber counts change.
    pub async fn subscribers_changed(&self) {
        self.subscribers_changed.notified().await;
    }

    /// Returns a [`tokio::sync::futures::Notified`] waiter that can be pinned and `.enable()`d
    /// before checking subscriber predicates to prevent lost wakeups.
    pub fn subscribers_changed_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.subscribers_changed.notified()
    }

    /// Moves one connection's subscription from `old` to `new`, updating topic counters.
    pub fn update_topic_counts(&self, old: DaemonTopicSet, new: DaemonTopicSet) {
        if old == new {
            return;
        }
        for topic in DaemonTopic::ALL {
            let counter = &self.topic_subscribers[topic.index()];
            match (old.contains(topic), new.contains(topic)) {
                (false, true) => {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                (true, false) => {
                    let mut cur = counter.load(Ordering::SeqCst);
                    while cur > 0 {
                        match counter.compare_exchange_weak(
                            cur,
                            cur - 1,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(_) => break,
                            Err(next) => cur = next,
                        }
                    }
                }
                _ => {}
            }
        }
        self.subscribers_changed.notify_waiters();
    }

    /// Latest retained events for the topics in `topics`, oldest sequence first.
    #[must_use]
    pub fn retained_for(&self, topics: DaemonTopicSet) -> Vec<DaemonEventEnvelope> {
        let Ok(guard) = self.retained.lock() else {
            return Vec::new();
        };
        let mut out: Vec<DaemonEventEnvelope> = guard
            .iter()
            .filter(|(topic, _)| topics.contains(**topic))
            .map(|(_, env)| env.clone())
            .collect();
        out.sort_by_key(|(seq, _)| *seq);
        out
    }

    /// Overrides the soft 5h USD quota used for burn gauges.
    pub fn set_agent_quota_usd(&self, quota_usd: f64) {
        if quota_usd.is_finite() && quota_usd > 0.0 {
            self.quota_usd_bits
                .store(quota_usd.to_bits(), Ordering::Relaxed);
        }
    }

    fn agent_quota_usd(&self) -> f64 {
        f64::from_bits(self.quota_usd_bits.load(Ordering::Relaxed))
    }

    /// Maps a [`CoreEvent`] observed by the daemon onto push events and publishes them.
    ///
    /// Returns the number of push events published.
    pub fn observe_core_event(&self, event: &CoreEvent) -> usize {
        match event {
            CoreEvent::ResourceTick(snap) => {
                if self.has_subscribers(DaemonTopic::ResourceTick) {
                    self.publish(resource_tick_event(snap));
                    1
                } else {
                    0
                }
            }
            CoreEvent::AgentTick(tree) => {
                let active = u32::try_from(tree.active_count).unwrap_or(u32::MAX);
                self.update_burn(|b| b.active_agents = Some(active))
            }
            CoreEvent::AgentUsageReady(report) => {
                let w = &report.rolling_window;
                self.update_burn(|b| {
                    b.window_hours = w.window_hours;
                    b.window_tokens = w.window_tokens;
                    b.window_usd = w.window_usd;
                    b.burn_rate_usd_per_hour = w.burn_rate_usd_per_hour;
                    b.has_window = true;
                })
            }
            CoreEvent::TriggersEvaluated(alerts) => self.publish_trigger_alerts(alerts),
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                ..
            } => {
                self.publish(DaemonEvent::SmartHealthTransition {
                    device: device_id.clone(),
                    model: None,
                    previous_grade: smart_grade_label(*previous_grade).to_string(),
                    new_grade: smart_grade_label(*new_grade).to_string(),
                });
                1
            }
            CoreEvent::OutdatedPackagesReady(report) => {
                self.publish(pending_safe_updates_event(report));
                1
            }
            _ => 0,
        }
    }

    fn update_burn(&self, apply: impl FnOnce(&mut BurnInputs)) -> usize {
        let snapshot = {
            let Ok(mut guard) = self.burn.lock() else {
                return 0;
            };
            apply(&mut guard);
            if !guard.has_window && guard.active_agents.is_none() {
                return 0;
            }
            AgentBurnSnapshot::from_window(
                guard.active_agents.unwrap_or(0),
                guard.window_hours,
                guard.window_tokens,
                guard.window_usd,
                guard.burn_rate_usd_per_hour,
                self.agent_quota_usd(),
            )
        };
        self.publish(DaemonEvent::AgentBurnUpdate { burn: snapshot });
        1
    }

    /// Publishes newly fired trigger alerts, skipping IDs already pushed recently.
    pub fn publish_trigger_alerts(&self, alerts: &[TriggerAlertEvent]) -> usize {
        let mut published = 0usize;
        for alert in alerts {
            let fresh = self.seen_trigger_ids.lock().is_ok_and(|mut seen| {
                if seen.iter().any(|id| *id == alert.id) {
                    return false;
                }
                seen.push_back(alert.id.clone());
                while seen.len() > TRIGGER_DEDUP_WINDOW {
                    seen.pop_front();
                }
                true
            });
            if fresh {
                self.publish(DaemonEvent::TriggerAlert {
                    rule_id: alert.rule_id.clone(),
                    title: alert.title.clone(),
                    detail: alert.detail.clone(),
                    triggered_at_ms: alert.triggered_at.timestamp_millis(),
                });
                published += 1;
            }
        }
        published
    }

    /// Publishes newly detected [`crate::agent_ingest::StuckLoopAlert`]s as [`DaemonEvent::TriggerAlert`],
    /// skipping alert IDs already pushed recently.
    pub fn publish_stuck_loop_alerts(
        &self,
        alerts: &[crate::agent_ingest::StuckLoopAlert],
    ) -> usize {
        let mut published = 0usize;
        for alert in alerts {
            let fresh = self.seen_trigger_ids.lock().is_ok_and(|mut seen| {
                if seen.iter().any(|id| *id == alert.alert_id) {
                    return false;
                }
                seen.push_back(alert.alert_id.clone());
                while seen.len() > TRIGGER_DEDUP_WINDOW {
                    seen.pop_front();
                }
                true
            });
            if fresh {
                self.publish(DaemonEvent::TriggerAlert {
                    rule_id: format!("agent_ingest.stuck_loop:{}", alert.session_id),
                    title: format!(
                        "Stuck-Agent Loop: {} ({})",
                        alert.harness_id, alert.tool_name
                    ),
                    detail: alert.detail.clone(),
                    triggered_at_ms: alert.detected_at_ms,
                });
                published += 1;
            }
        }
        published
    }

    /// Publishes newly detected live [`broomie_monitor::PersistenceWriteEvent`]s as
    /// [`DaemonEvent::TriggerAlert`], deduplicating recently emitted alert IDs.
    pub fn publish_persistence_alerts(
        &self,
        events: &[broomie_monitor::PersistenceWriteEvent],
    ) -> usize {
        let mut published = 0usize;
        for ev in events {
            let fresh = self.seen_trigger_ids.lock().is_ok_and(|mut seen| {
                if seen.iter().any(|id| *id == ev.id) {
                    return false;
                }
                seen.push_back(ev.id.clone());
                while seen.len() > TRIGGER_DEDUP_WINDOW {
                    seen.pop_front();
                }
                true
            });
            if fresh {
                self.publish(DaemonEvent::TriggerAlert {
                    rule_id: format!("sentinel.persistence:{}", ev.kind.as_str()),
                    title: format!("Persistence Watchdog: {}", ev.kind.as_str()),
                    detail: ev.summary.clone(),
                    triggered_at_ms: ev.detected_at_ms,
                });
                published += 1;
            }
        }
        published
    }

    /// Compares a fresh hardware snapshot with the last known per-drive grades and publishes
    /// [`DaemonEvent::SmartHealthTransition`] for every drive whose grade changed.
    ///
    /// The first observation of a healthy or unknown drive is recorded silently.
    pub fn publish_smart_transitions(&self, hw: &HardwareHealthSnapshot) -> usize {
        let events = {
            let Ok(mut grades) = self.smart_grades.lock() else {
                return 0;
            };
            collect_disk_grade_transitions(&mut grades, &hw.smart_disks)
        };
        let n = events.len();
        for ev in events {
            self.publish(ev);
        }
        n
    }
}

/// Compact [`DaemonEvent::ResourceTick`] built from a full or lite resource snapshot.
#[must_use]
pub fn resource_tick_event(snap: &ResourceSnapshot) -> DaemonEvent {
    DaemonEvent::ResourceTick {
        cpu_percent: snap.cpu_total_percent,
        mem_used_bytes: snap.mem_used_bytes,
        mem_total_bytes: snap.mem_total_bytes,
        net_rx_bps: snap.net_rx_bytes_per_sec,
        net_tx_bps: snap.net_tx_bytes_per_sec,
    }
}

/// Stable lowercase label for a [`SmartHealthGrade`].
#[must_use]
pub const fn smart_grade_label(grade: SmartHealthGrade) -> &'static str {
    match grade {
        SmartHealthGrade::Healthy => "healthy",
        SmartHealthGrade::Warning => "warning",
        SmartHealthGrade::Failing => "failing",
        SmartHealthGrade::Unknown => "unknown",
    }
}

/// Coarse grade label for one drive in a [`HardwareHealthSnapshot`].
#[must_use]
pub fn disk_grade_label(disk: &DiskSmartHealth) -> &'static str {
    if disk.healthy == Some(false) {
        return "failing";
    }
    if disk.wear_percent_used.is_some_and(|w| w >= 90) {
        return "warning";
    }
    match disk.healthy {
        Some(true) => "healthy",
        _ => "unknown",
    }
}

fn collect_disk_grade_transitions(
    grades: &mut HashMap<String, &'static str>,
    disks: &[DiskSmartHealth],
) -> Vec<DaemonEvent> {
    let mut out = Vec::new();
    for disk in disks {
        let next = disk_grade_label(disk);
        let prev = grades.insert(disk.device.clone(), next);
        let changed = match prev {
            Some(p) => p != next,
            None => !matches!(next, "healthy" | "unknown"),
        };
        if changed {
            out.push(DaemonEvent::SmartHealthTransition {
                device: disk.device.clone(),
                model: disk.model.clone(),
                previous_grade: prev.unwrap_or("unknown").to_string(),
                new_grade: next.to_string(),
            });
        }
    }
    out
}

fn leading_major(version: &str) -> Option<u64> {
    let trimmed = version.trim();
    let trimmed = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let trimmed = trimmed.split_once(':').map_or(trimmed, |(_, rest)| rest);
    let digits: String = trimmed.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Returns `true` when updating `current` to `latest` keeps the same major version.
///
/// Unknown or unparsable versions are never treated as safe.
#[must_use]
pub fn is_safe_update(current: &str, latest: &str) -> bool {
    if current.trim() == latest.trim() {
        return false;
    }
    match (leading_major(current), leading_major(latest)) {
        (Some(cur), Some(lat)) => cur == lat,
        _ => false,
    }
}

/// Builds the [`DaemonEvent::PendingSafeUpdates`] summary for an outdated-package report.
#[must_use]
pub fn pending_safe_updates_event(report: &OutdatedReport) -> DaemonEvent {
    let safe: Vec<&str> = report
        .packages
        .iter()
        .filter(|p| is_safe_update(&p.current_version, &p.latest_version))
        .map(|p| p.name.as_str())
        .collect();
    DaemonEvent::PendingSafeUpdates {
        count: u32::try_from(safe.len()).unwrap_or(u32::MAX),
        sample_names: safe
            .into_iter()
            .take(MAX_PENDING_UPDATE_SAMPLE_NAMES)
            .map(str::to_string)
            .collect(),
    }
}

/// Per-connection push subscription: topic set, forwarder task and counter bookkeeping.
///
/// Dropping it aborts the forwarder, releases the broadcast receiver and decrements every
/// topic counter, so a disconnecting client never leaks bus state.
pub struct ConnectionSubscription {
    bus: Arc<DaemonEventBus>,
    topics: DaemonTopicSet,
    topics_tx: watch::Sender<DaemonTopicSet>,
    forwarder: Option<tokio::task::JoinHandle<()>>,
    cancel: CancellationToken,
}

impl ConnectionSubscription {
    /// Creates an empty subscription whose forwarder stops when `parent_cancel` fires.
    #[must_use]
    pub fn new(bus: Arc<DaemonEventBus>, parent_cancel: &CancellationToken) -> Self {
        let (topics_tx, _rx) = watch::channel(DaemonTopicSet::EMPTY);
        Self {
            bus,
            topics: DaemonTopicSet::EMPTY,
            topics_tx,
            forwarder: None,
            cancel: parent_cancel.child_token(),
        }
    }

    /// Currently subscribed topics.
    #[must_use]
    pub const fn topics(&self) -> DaemonTopicSet {
        self.topics
    }

    /// Adds `topics` (empty = all). Returns retained events for the newly added topics.
    pub fn subscribe(
        &mut self,
        topics: &[DaemonTopic],
        out_tx: &mpsc::Sender<ServerFrame>,
    ) -> Vec<DaemonEventEnvelope> {
        let added = DaemonTopicSet::from_topics_or_all(topics).difference(self.topics);
        let next = self.topics.union(added);
        self.set_topics(next, out_tx);
        self.bus.retained_for(added)
    }

    /// Removes `topics` (empty = all).
    pub fn unsubscribe(&mut self, topics: &[DaemonTopic], out_tx: &mpsc::Sender<ServerFrame>) {
        let removed = DaemonTopicSet::from_topics_or_all(topics);
        let next = self.topics.difference(removed);
        self.set_topics(next, out_tx);
    }

    fn set_topics(&mut self, next: DaemonTopicSet, out_tx: &mpsc::Sender<ServerFrame>) {
        let prev = self.topics;
        self.topics = next;
        self.topics_tx.send_replace(next);
        self.bus.update_topic_counts(prev, next);
        if next.is_empty() {
            self.stop_forwarder();
        } else if self.forwarder.is_none() {
            let rx = self.bus.subscribe_raw();
            let topics_rx = self.topics_tx.subscribe();
            let out = out_tx.clone();
            let cancel = self.cancel.child_token();
            self.forwarder = Some(tokio::spawn(run_push_forwarder(rx, topics_rx, out, cancel)));
        }
    }

    fn stop_forwarder(&mut self) {
        if let Some(handle) = self.forwarder.take() {
            handle.abort();
        }
    }
}

impl Drop for ConnectionSubscription {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.stop_forwarder();
        let prev = self.topics;
        self.topics = DaemonTopicSet::EMPTY;
        self.bus.update_topic_counts(prev, DaemonTopicSet::EMPTY);
    }
}

/// Forwards bus events matching the connection's topic set into its outbound frame queue.
///
/// Lagged receivers skip the oldest events; the skipped count is reported in the next
/// [`ServerFrame::PushEvent`] as `dropped`.
pub async fn run_push_forwarder(
    mut rx: broadcast::Receiver<DaemonEventEnvelope>,
    topics_rx: watch::Receiver<DaemonTopicSet>,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
) {
    let mut dropped: u64 = 0;
    loop {
        let recv = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            recv = rx.recv() => recv,
        };
        match recv {
            Ok((seq, event)) => {
                if !topics_rx.borrow().contains(event.topic()) {
                    continue;
                }
                let frame = ServerFrame::PushEvent {
                    seq,
                    dropped: std::mem::take(&mut dropped),
                    event: Box::new((*event).clone()),
                };
                let sent = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    sent = out_tx.send(frame) => sent,
                };
                if sent.is_err() {
                    break;
                }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                dropped = dropped.saturating_add(skipped);
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use broomie_analyzer::OutdatedPackage;

    use super::*;

    fn tick(cpu: f32) -> DaemonEvent {
        DaemonEvent::ResourceTick {
            cpu_percent: cpu,
            mem_used_bytes: 1,
            mem_total_bytes: 2,
            net_rx_bps: 0.0,
            net_tx_bps: 0.0,
        }
    }

    #[test]
    fn safe_update_classifier_only_accepts_same_major_bumps() {
        assert!(is_safe_update("1.2.3", "1.4.0"));
        assert!(is_safe_update("v2.0.0", "2.0.1"));
        assert!(is_safe_update("1:4.2-1", "1:4.3-1"));
        assert!(!is_safe_update("1.9.9", "2.0.0"));
        assert!(!is_safe_update("", "1.0.0"));
        assert!(!is_safe_update("abc", "def"));
        assert!(!is_safe_update("1.0.0", "1.0.0"));
    }

    #[test]
    fn pending_safe_updates_event_counts_and_bounds_sample_names() {
        let mk = |name: &str, cur: &str, lat: &str| OutdatedPackage {
            manager: "brew".to_string(),
            name: name.to_string(),
            current_version: cur.to_string(),
            latest_version: lat.to_string(),
            update_command: String::new(),
        };
        let mut packages: Vec<OutdatedPackage> = (0..8)
            .map(|i| mk(&format!("pkg{i}"), "1.0.0", "1.1.0"))
            .collect();
        packages.push(mk("major", "1.0.0", "2.0.0"));
        let report = OutdatedReport {
            packages,
            checked_managers: vec!["brew".to_string()],
            duration_ms: 1,
        };
        let DaemonEvent::PendingSafeUpdates {
            count,
            sample_names,
        } = pending_safe_updates_event(&report)
        else {
            panic!("expected PendingSafeUpdates");
        };
        assert_eq!(count, 8);
        assert_eq!(sample_names.len(), MAX_PENDING_UPDATE_SAMPLE_NAMES);
        assert!(!sample_names.iter().any(|n| n == "major"));
    }

    #[test]
    fn disk_grade_transitions_skip_first_healthy_and_report_changes() {
        let disk = |healthy: Option<bool>, wear: Option<u8>| DiskSmartHealth {
            device: "/dev/nvme0".to_string(),
            model: Some("TestDrive".to_string()),
            wear_percent_used: wear,
            temperature_celsius: None,
            power_on_hours: None,
            data_units_written_tb: None,
            healthy,
            detail: String::new(),
        };
        let mut grades = HashMap::new();
        assert!(
            collect_disk_grade_transitions(&mut grades, &[disk(Some(true), Some(3))]).is_empty()
        );
        assert!(
            collect_disk_grade_transitions(&mut grades, &[disk(Some(true), Some(4))]).is_empty()
        );
        let warn = collect_disk_grade_transitions(&mut grades, &[disk(Some(true), Some(92))]);
        assert_eq!(
            warn,
            vec![DaemonEvent::SmartHealthTransition {
                device: "/dev/nvme0".to_string(),
                model: Some("TestDrive".to_string()),
                previous_grade: "healthy".to_string(),
                new_grade: "warning".to_string(),
            }]
        );
        let fail = collect_disk_grade_transitions(&mut grades, &[disk(Some(false), Some(92))]);
        assert_eq!(fail.len(), 1);

        let mut fresh = HashMap::new();
        let first_failing = collect_disk_grade_transitions(&mut fresh, &[disk(Some(false), None)]);
        assert_eq!(
            first_failing.len(),
            1,
            "first failing observation must alert"
        );
    }

    #[test]
    fn topic_counters_track_subscribe_unsubscribe_and_drop() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let bus = Arc::new(DaemonEventBus::new(8));
            let cancel = CancellationToken::new();
            let (out_tx, _out_rx) = mpsc::channel(8);
            let mut sub = ConnectionSubscription::new(Arc::clone(&bus), &cancel);
            sub.subscribe(&[DaemonTopic::ResourceTick], &out_tx);
            assert_eq!(bus.subscriber_count(DaemonTopic::ResourceTick), 1);
            assert_eq!(bus.subscriber_count(DaemonTopic::TriggerAlert), 0);
            assert_eq!(bus.receiver_count(), 1);
            sub.subscribe(&[], &out_tx);
            assert!(
                DaemonTopic::ALL
                    .iter()
                    .all(|t| bus.subscriber_count(*t) == 1)
            );
            sub.unsubscribe(&[DaemonTopic::ResourceTick], &out_tx);
            assert_eq!(bus.subscriber_count(DaemonTopic::ResourceTick), 0);
            assert_eq!(bus.subscriber_count(DaemonTopic::TriggerAlert), 1);
            drop(sub);
            assert!(!bus.has_any_subscribers());
            // The aborted forwarder releases its receiver once the runtime polls it.
            tokio::time::timeout(Duration::from_secs(2), async {
                while bus.receiver_count() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("receiver released after drop");
        });
    }

    #[test]
    fn retained_topics_replay_latest_snapshot_to_late_subscribers() {
        let bus = DaemonEventBus::new(4);
        bus.publish(tick(1.0));
        let seq2 = bus.publish(tick(2.0));
        bus.publish(DaemonEvent::TriggerAlert {
            rule_id: "r".to_string(),
            title: "t".to_string(),
            detail: "d".to_string(),
            triggered_at_ms: 0,
        });
        let retained = bus.retained_for(DaemonTopicSet::all());
        assert_eq!(retained.len(), 1, "trigger alerts are not retained");
        assert_eq!(retained[0].0, seq2);
        assert_eq!(*retained[0].1, tick(2.0));
    }

    #[test]
    fn trigger_alerts_are_deduplicated_by_id() {
        let bus = DaemonEventBus::new(16);
        let alert = TriggerAlertEvent {
            id: "rule-a:1".to_string(),
            rule_id: "rule-a".to_string(),
            rule_name: "CPU".to_string(),
            metric: broomie_monitor::TriggerMetric::CpuPercent,
            comparator: broomie_monitor::TriggerComparator::Gt,
            observed_value: 99.0,
            threshold_value: 90.0,
            action_kind: broomie_monitor::TriggerActionKind::OsNotification,
            action_target: None,
            triggered_at: chrono::Utc::now(),
            title: "CPU high".to_string(),
            detail: "CPU at 99%".to_string(),
        };
        assert_eq!(bus.publish_trigger_alerts(std::slice::from_ref(&alert)), 1);
        assert_eq!(bus.publish_trigger_alerts(std::slice::from_ref(&alert)), 0);
    }

    #[test]
    fn persistence_watchdog_events_publish_deduped_trigger_alerts() {
        let bus = DaemonEventBus::new(16);
        let mut rx = bus.subscribe_raw();
        let ev = broomie_monitor::PersistenceWriteEvent {
            id: "sentinel.persistence:launch_agent:/Users/a/Library/LaunchAgents/x.plist:fp1"
                .to_string(),
            kind: broomie_monitor::PersistenceLocationKind::LaunchAgent,
            target_path: "/Users/a/Library/LaunchAgents/x.plist".to_string(),
            writer_pid: Some(4200),
            writer_name: Some("installer".to_string()),
            writer_binary: None,
            parent_pid: Some(4100),
            parent_name: Some("zsh".to_string()),
            detected_at_ms: 1_700_000_000_000,
            summary: "Persistence launch_agent created".to_string(),
        };
        assert_eq!(bus.publish_persistence_alerts(std::slice::from_ref(&ev)), 1);
        assert_eq!(bus.publish_persistence_alerts(std::slice::from_ref(&ev)), 0);
        let (_seq, msg) = rx.try_recv().expect("published DaemonEvent::TriggerAlert");
        match msg.as_ref() {
            DaemonEvent::TriggerAlert {
                rule_id, detail, ..
            } => {
                assert_eq!(rule_id, "sentinel.persistence:launch_agent");
                assert!(detail.contains("launch_agent"));
            }
            other => panic!("expected TriggerAlert, got {other:?}"),
        }
    }
}
