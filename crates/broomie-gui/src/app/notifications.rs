//! Native OS desktop notification dispatcher for background events when the GUI window
//! is minimized or hidden in the system tray.

use std::path::Path;

use broomie_core::platform::is_real_home_dir;
#[cfg(test)]
use broomie_core::platform::notifications::NotificationOutcome;
use broomie_core::platform::notifications::{
    DesktopNotification, is_desktop_notification_supported, send_desktop_notification,
};
use broomie_core::{BackgroundJobInfo, CoreEvent};

use super::tray_poll::RuneAppState;
use crate::state::notifications::{NotificationPolicyContext, now_epoch_secs};

/// Dispatches `notifications` through an injectable hook (`F`), collecting outcomes.
#[cfg(test)]
pub(crate) fn dispatch_with_hook<F>(
    notifications: Vec<DesktopNotification>,
    notifier: F,
) -> Vec<Result<NotificationOutcome, String>>
where
    F: FnMut(&DesktopNotification) -> Result<NotificationOutcome, String>,
{
    notifications.iter().map(notifier).collect()
}

/// Evaluates an incoming [`CoreEvent`] against tray notification policy and dispatches any
/// resulting notifications via `notifier`.
#[cfg(test)]
pub(crate) fn notify_core_event_with_hook<F>(
    s: &mut RuneAppState,
    event: &CoreEvent,
    now_secs: u64,
    notifier: F,
) -> Vec<Result<NotificationOutcome, String>>
where
    F: FnMut(&DesktopNotification) -> Result<NotificationOutcome, String>,
{
    let ctx = NotificationPolicyContext {
        window_visible: s.window_visible,
        tray_notifications_enabled: s.gui.tray_notifications_enabled,
        config: &s.gui.config,
        lang: s.gui.active_lang(),
    };
    let notifications = s
        .gui
        .tray_notification_tracker
        .collect_for_event(event, ctx, now_secs);
    dispatch_with_hook(notifications, notifier)
}

/// Evaluates newly polled daemon background jobs against `prev_jobs` and dispatches any
/// finished-job notifications via `notifier`.
#[cfg(test)]
pub(crate) fn notify_daemon_jobs_with_hook<F>(
    s: &mut RuneAppState,
    prev_jobs: &[BackgroundJobInfo],
    next_jobs: &[BackgroundJobInfo],
    now_secs: u64,
    notifier: F,
) -> Vec<Result<NotificationOutcome, String>>
where
    F: FnMut(&DesktopNotification) -> Result<NotificationOutcome, String>,
{
    let ctx = NotificationPolicyContext {
        window_visible: s.window_visible,
        tray_notifications_enabled: s.gui.tray_notifications_enabled,
        config: &s.gui.config,
        lang: s.gui.active_lang(),
    };
    let notifications = s
        .gui
        .tray_notification_tracker
        .collect_for_background_jobs(prev_jobs, next_jobs, ctx, now_secs);
    dispatch_with_hook(notifications, notifier)
}

/// Evaluates `event` in live runtime and spawns non-blocking OS desktop notification delivery.
pub(super) fn notify_core_event_if_minimized(s: &mut RuneAppState, event: &CoreEvent) {
    let ctx = NotificationPolicyContext {
        window_visible: s.window_visible,
        tray_notifications_enabled: s.gui.tray_notifications_enabled,
        config: &s.gui.config,
        lang: s.gui.active_lang(),
    };
    let notifs = s
        .gui
        .tray_notification_tracker
        .collect_for_event(event, ctx, now_epoch_secs());
    spawn_live_desktop_notifications(&s.rt_handle, &s.home_dir, notifs);

    if matches!(
        event,
        CoreEvent::ResourceTick(_)
            | CoreEvent::HardwareHealthReady(_)
            | CoreEvent::DeepSensorsReady(_)
    ) {
        let mb = &s.gui.config.menubar_stats;
        if mb.alerts.enabled && !mb.paused {
            let res = s.gui.resources.as_ref();
            let cpu_percent = res.map(|r| r.cpu_total_percent);
            let ram_percent = res.and_then(|r| {
                (r.mem_total_bytes > 0).then(|| {
                    ((r.mem_used_bytes as f64 / r.mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0)
                        as f32
                })
            });
            let min_disk_free_percent = res.and_then(|r| {
                r.disks
                    .iter()
                    .filter(|d| d.total_bytes > 0)
                    .map(|d| {
                        (
                            d.mount_point.display().to_string(),
                            ((d.available_bytes as f64 / d.total_bytes as f64) * 100.0)
                                .clamp(0.0, 100.0) as f32,
                        )
                    })
                    .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            });
            let max_temp_celsius = res
                .and_then(|r| r.cpu_temp_celsius.map(|t| ("CPU".to_string(), t)))
                .or_else(|| {
                    s.gui.deep_sensors.as_ref().and_then(|d| {
                        d.apple_silicon
                            .as_ref()
                            .and_then(|a| a.cpu_temp_celsius.map(|t| ("CPU".to_string(), t)))
                    })
                });
            let battery = s
                .gui
                .hardware_health
                .as_ref()
                .and_then(|h| h.battery.as_ref())
                .filter(|b| b.present)
                .and_then(|b| b.percent.map(|p| (p, b.charging)));
            let bt_vec: Vec<(String, u8, bool)> = s
                .gui
                .hardware_health
                .as_ref()
                .map(|h| {
                    h.bluetooth_batteries
                        .iter()
                        .filter_map(|b| {
                            b.battery_percent
                                .map(|p| (b.name.clone(), p, b.charging == Some(true)))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let sample = broomie_core::MenuBarAlertSample {
                cpu_percent,
                ram_percent,
                min_disk_free_percent,
                max_temp_celsius,
                battery,
                bluetooth_batteries: &bt_vec,
            };
            let evaluated =
                broomie_core::evaluate_menubar_alerts(&mb.alerts, mb.temperature_unit, &sample);
            if !evaluated.is_empty() {
                let alert_ctx = NotificationPolicyContext {
                    window_visible: s.window_visible,
                    tray_notifications_enabled: s.gui.tray_notifications_enabled,
                    config: &s.gui.config,
                    lang: s.gui.active_lang(),
                };
                let alert_notifs = s.gui.tray_notification_tracker.collect_for_menubar_alerts(
                    &evaluated,
                    alert_ctx,
                    now_epoch_secs(),
                );
                spawn_live_desktop_notifications(&s.rt_handle, &s.home_dir, alert_notifs);
            }
        }
    }
}

/// Evaluates daemon job transitions in live runtime and spawns OS notification delivery.
pub(super) fn notify_daemon_jobs_if_minimized(
    s: &mut RuneAppState,
    prev_jobs: &[BackgroundJobInfo],
    next_jobs: &[BackgroundJobInfo],
) {
    let ctx = NotificationPolicyContext {
        window_visible: s.window_visible,
        tray_notifications_enabled: s.gui.tray_notifications_enabled,
        config: &s.gui.config,
        lang: s.gui.active_lang(),
    };
    let notifs = s.gui.tray_notification_tracker.collect_for_background_jobs(
        prev_jobs,
        next_jobs,
        ctx,
        now_epoch_secs(),
    );
    spawn_live_desktop_notifications(&s.rt_handle, &s.home_dir, notifs);
}

fn spawn_live_desktop_notifications(
    rt_handle: &tokio::runtime::Handle,
    home_dir: &Path,
    notifications: Vec<DesktopNotification>,
) {
    if notifications.is_empty()
        || cfg!(test)
        || !is_real_home_dir(home_dir)
        || !is_desktop_notification_supported()
    {
        return;
    }
    rt_handle.spawn_blocking(move || {
        for n in notifications {
            if let Err(err) = send_desktop_notification(&n) {
                tracing::debug!(%err, "tray desktop notification delivery failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use std::time::Instant;

    use broomie_core::monitor::{
        SmartHealthGrade, TriggerActionKind, TriggerAlertEvent, TriggerComparator, TriggerMetric,
    };
    use broomie_core::platform::notifications::NotificationUrgency;
    use broomie_core::storage::SentinelEventRecord;
    use broomie_core::{BackgroundJobInfo, BackgroundJobState, CoreEvent, MockCoreBackend};
    use chrono::Utc;
    use rune::{App, AppSpec};

    use super::*;
    use crate::app::{
        GuiTaskManager, tray_overlay::TrayOverlays, tray_poll::RuneAppState, view_app_state,
    };
    use crate::state::GuiState;

    fn test_app_state(window_visible: bool) -> (tokio::runtime::Runtime, RuneAppState) {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let backend = Arc::new(MockCoreBackend::new());
        let mut gui = GuiState::from_backend(backend.as_ref());
        gui.tray_notifications_enabled = true;
        let spec = AppSpec::new(
            "test-notifications",
            (1280.0, 900.0),
            || unreachable!(),
            view_app_state,
        );
        let app = App::new(spec);
        let app_handle = app.handle();
        let state = RuneAppState {
            gui,
            backend: backend.clone(),
            rt_handle: rt.handle().clone(),
            tasks: GuiTaskManager::new(
                rt.handle().clone(),
                backend,
                app_handle.clone(),
                Arc::new(AtomicU64::new(0)),
            ),
            home_dir: PathBuf::from("/tmp/broomie-notif-test"),
            tray: None,
            tray_rx: None,
            last_tray_fingerprint: None,
            window_visible,
            popup_menu: None,
            field_menu: None,
            last_live_poll: Instant::now(),
            last_tray_poll: Instant::now(),
            last_auto_fetched_snapshot: None,
            last_auto_fetched_source: None,
            force_update_detaching_gen: None,
            force_update_prep_gen: 0,
            quitting_for_update: false,
            tray_overlays: TrayOverlays::default(),
            app_handle,
        };
        (rt, state)
    }

    #[test]
    fn injectable_notifier_fires_when_hidden_and_respects_visibility_and_opt_out() {
        let (_rt, mut s) = test_app_state(false);
        let delivered: RefCell<Vec<DesktopNotification>> = RefCell::new(Vec::new());
        let mut record_hook = |n: &DesktopNotification| -> Result<NotificationOutcome, String> {
            delivered.borrow_mut().push(n.clone());
            Ok(NotificationOutcome::Delivered {
                backend: "test-hook".to_string(),
            })
        };

        // 1. Trigger alert when minimized/hidden -> Delivered
        let trig = CoreEvent::TriggersEvaluated(vec![TriggerAlertEvent {
            id: "trig-1".to_string(),
            rule_id: "rule-disk".to_string(),
            rule_name: "Low Disk".to_string(),
            metric: TriggerMetric::DiskFreeGib,
            comparator: TriggerComparator::Lt,
            observed_value: 2.0,
            threshold_value: 5.0,
            action_kind: TriggerActionKind::OsNotification,
            action_target: None,
            triggered_at: Utc::now(),
            title: "Low Disk Space".to_string(),
            detail: "2.0 GiB left".to_string(),
        }]);
        let res = notify_core_event_with_hook(&mut s, &trig, 100, &mut record_hook);
        assert_eq!(res.len(), 1);
        assert_eq!(delivered.borrow().len(), 1);
        assert_eq!(delivered.borrow()[0].urgency, NotificationUrgency::Critical);

        // 2. Same rule within cooldown -> suppressed
        let trig2 = CoreEvent::TriggersEvaluated(vec![TriggerAlertEvent {
            id: "trig-2".to_string(),
            rule_id: "rule-disk".to_string(),
            rule_name: "Low Disk".to_string(),
            metric: TriggerMetric::DiskFreeGib,
            comparator: TriggerComparator::Lt,
            observed_value: 1.5,
            threshold_value: 5.0,
            action_kind: TriggerActionKind::OsNotification,
            action_target: None,
            triggered_at: Utc::now(),
            title: "Low Disk Space".to_string(),
            detail: "1.5 GiB left".to_string(),
        }]);
        assert!(notify_core_event_with_hook(&mut s, &trig2, 130, &mut record_hook).is_empty());

        // 3. Sentinel + SMART failing + Daemon Job finished
        let sentinel = CoreEvent::SentinelEventsReady(vec![SentinelEventRecord {
            id: Some(7),
            captured_at: Utc::now(),
            app_name: "HelperFoo".to_string(),
            trigger_path: "/Applications/HelperFoo.app".to_string(),
            event_kind: "app_uninstalled_remnants".to_string(),
            remnant_count: 2,
            remnant_bytes: 12 * 1024 * 1024,
            detail_json: "{}".to_string(),
            acknowledged: false,
        }]);
        notify_core_event_with_hook(&mut s, &sentinel, 200, &mut record_hook);
        assert_eq!(delivered.borrow().len(), 2);

        let smart = CoreEvent::SmartFailureTransitionAlert {
            device_id: "nvme0".to_string(),
            previous_grade: SmartHealthGrade::Healthy,
            new_grade: SmartHealthGrade::Failing,
            reasons: vec!["Critical media error".to_string()],
        };
        notify_core_event_with_hook(&mut s, &smart, 205, &mut record_hook);
        assert_eq!(delivered.borrow().len(), 3);
        assert_eq!(delivered.borrow()[2].urgency, NotificationUrgency::Critical);

        let prev_jobs = vec![BackgroundJobInfo {
            job_id: "daemon-job-1".to_string(),
            label: "Quarantine Purge".to_string(),
            state: BackgroundJobState::Running,
            started_at: Utc::now(),
            finished_at: None,
            event_count: 1,
            error: None,
            dedup_key: None,
        }];
        let next_jobs = vec![BackgroundJobInfo {
            job_id: "daemon-job-1".to_string(),
            label: "Quarantine Purge".to_string(),
            state: BackgroundJobState::Failed,
            started_at: Utc::now(),
            finished_at: Some(Utc::now()),
            event_count: 3,
            error: Some("disk full".to_string()),
            dedup_key: None,
        }];
        notify_daemon_jobs_with_hook(&mut s, &prev_jobs, &next_jobs, 210, &mut record_hook);
        assert_eq!(delivered.borrow().len(), 4);
        assert_eq!(delivered.borrow()[3].urgency, NotificationUrgency::Critical);

        // 4. Opt-out mutes future alerts
        s.gui.tray_notifications_enabled = false;
        let smart2 = CoreEvent::SmartFailureTransitionAlert {
            device_id: "nvme1".to_string(),
            previous_grade: SmartHealthGrade::Healthy,
            new_grade: SmartHealthGrade::Failing,
            reasons: vec!["Pre-fail".to_string()],
        };
        assert!(notify_core_event_with_hook(&mut s, &smart2, 500, &mut record_hook).is_empty());
        assert_eq!(delivered.borrow().len(), 4);

        // 5. Window visible suppresses delivery
        s.gui.tray_notifications_enabled = true;
        s.window_visible = true;
        assert!(notify_core_event_with_hook(&mut s, &smart2, 550, &mut record_hook).is_empty());
        assert_eq!(delivered.borrow().len(), 4);
    }
}
