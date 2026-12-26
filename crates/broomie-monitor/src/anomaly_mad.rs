//! Zero-config rolling Median Absolute Deviation (MAD) statistical anomaly scoring.
//!
//! Replaces brittle static alert thresholds with scale-invariant robust statistics
//! computed directly over the 900-sample [`ProcessReplayRingBuffer`] telemetry history.

use serde::{Deserialize, Serialize};

use crate::resources::ProcessReplayRingBuffer;

/// Gaussian consistency factor (`Phi^-1(0.75)`) scaling MAD to standard-deviation units.
pub const MAD_CONSISTENCY_FACTOR: f64 = 0.6745;

/// Configuration for zero-config rolling MAD anomaly scoring.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MadAnomalyConfig {
    /// Minimum historical samples required before emitting warning/critical anomalies.
    pub min_samples: usize,
    /// Modified Z-score threshold for [`MadAnomalySeverity::Warning`] (default: `3.5`).
    pub warning_z_threshold: f64,
    /// Modified Z-score threshold for [`MadAnomalySeverity::Critical`] (default: `5.0`).
    pub critical_z_threshold: f64,
    /// Minimum absolute delta above the rolling median required to flag an anomaly, preventing
    /// noisy triggers on near-constant low-value series (default: `2.0`).
    pub min_delta_floor: f64,
}

impl Default for MadAnomalyConfig {
    fn default() -> Self {
        Self {
            min_samples: 15,
            warning_z_threshold: 3.5,
            critical_z_threshold: 5.0,
            min_delta_floor: 2.0,
        }
    }
}

/// Severity grade assigned by [`score_rolling_mad`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MadAnomalySeverity {
    #[default]
    Normal,
    Warning,
    Critical,
}

/// Robust rolling MAD statistical anomaly evaluation for a single telemetry metric.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MadAnomalyScore {
    /// Metric identifier (`"cpu_pct"`, `"mem_pct"`, `"disk_io_mbs"`, `"net_kib_s"`, etc.).
    pub metric: String,
    /// Latest observed sample value.
    pub value: f64,
    /// Rolling window median.
    pub median: f64,
    /// Rolling Median Absolute Deviation (`median(|x_i - median|)`).
    pub mad: f64,
    /// Signed modified Z-score (`0.6745 * (value - median) / mad`).
    pub modified_z: f64,
    /// Derived anomaly severity (`Normal`, `Warning`, or `Critical`).
    pub severity: MadAnomalySeverity,
    /// Number of finite baseline samples included in the rolling window.
    pub sample_count: usize,
}

/// Returns the effective minimum delta floor for `metric`.
///
/// Uses metric-specific default floors when `config.min_delta_floor` is left at the sentinel
/// default value (`2.0`) or is non-finite (`NaN` / `±inf`), so high-magnitude series like
/// `net_kib_s` don't alert on tiny jitter while low-magnitude series like `disk_io_mbs` remain
/// responsive.
#[must_use]
pub fn min_delta_floor_for_metric(metric: &str, config: &MadAnomalyConfig) -> f64 {
    let default_floor = MadAnomalyConfig::default().min_delta_floor;
    if config.min_delta_floor.is_finite() && (config.min_delta_floor - default_floor).abs() > 1e-9 {
        return config.min_delta_floor.max(1e-6);
    }
    match metric {
        "cpu_pct" => 2.0,
        "mem_pct" => 2.0,
        "disk_io_mbs" => 1.0,
        "net_kib_s" => 64.0,
        _ => default_floor,
    }
}

fn median_unsorted(vals: &mut [f64]) -> f64 {
    let n = vals.len();
    if n == 0 {
        return 0.0;
    }
    let mid = n / 2;
    let (left, mid_val, _) = vals.select_nth_unstable_by(mid, f64::total_cmp);
    if n % 2 == 1 {
        *mid_val
    } else {
        let lower = left.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        0.5 * (lower + *mid_val)
    }
}

fn score_rolling_mad_with_scratch(
    metric: &str,
    history: &[f64],
    current: f64,
    config: &MadAnomalyConfig,
    vals: &mut Vec<f64>,
    abs_devs: &mut Vec<f64>,
) -> MadAnomalyScore {
    let clean_current = if current.is_finite() { current } else { 0.0 };
    vals.clear();
    vals.extend(history.iter().copied().filter(|v| v.is_finite()));
    let sample_count = vals.len();

    if sample_count == 0 {
        return MadAnomalyScore {
            metric: metric.to_string(),
            value: clean_current,
            median: clean_current,
            mad: 0.0,
            modified_z: 0.0,
            severity: MadAnomalySeverity::Normal,
            sample_count: 0,
        };
    }

    let median = median_unsorted(vals);

    abs_devs.clear();
    abs_devs.extend(vals.iter().map(|v| (v - median).abs()));
    let mad = median_unsorted(abs_devs);

    let delta = clean_current - median;
    let floor = min_delta_floor_for_metric(metric, config);

    let modified_z = if mad > 1e-9 {
        MAD_CONSISTENCY_FACTOR * delta / mad
    } else if delta.abs() >= floor {
        // Constant baseline (MAD == 0): scale cleanly by `floor` so sustained flat
        // series still flag genuine spikes without dividing by zero or producing NaN/Inf.
        let scale = (floor * 0.25).max(1e-6);
        (MAD_CONSISTENCY_FACTOR * delta / scale).clamp(-100.0, 100.0)
    } else {
        0.0
    };

    let severity = if sample_count < config.min_samples || delta < floor {
        MadAnomalySeverity::Normal
    } else if modified_z >= config.critical_z_threshold {
        MadAnomalySeverity::Critical
    } else if modified_z >= config.warning_z_threshold {
        MadAnomalySeverity::Warning
    } else {
        MadAnomalySeverity::Normal
    };

    MadAnomalyScore {
        metric: metric.to_string(),
        value: clean_current,
        median,
        mad,
        modified_z,
        severity,
        sample_count,
    }
}

/// Computes the zero-config rolling MAD anomaly score for `current` against `history`.
///
/// Only positive upward spikes (`value > median`) trigger `Warning`/`Critical` alerts so drops
/// back to idle after a burst are never misclassified as anomalies.
#[must_use]
pub fn score_rolling_mad(
    metric: &str,
    history: &[f64],
    current: f64,
    config: &MadAnomalyConfig,
) -> MadAnomalyScore {
    let mut vals = Vec::with_capacity(history.len());
    let mut abs_devs = Vec::with_capacity(history.len());
    score_rolling_mad_with_scratch(metric, history, current, config, &mut vals, &mut abs_devs)
}

/// Scores the latest sample in a [`ProcessReplayRingBuffer`] against its preceding rolling window
/// for CPU %, RAM %, Disk I/O MB/s, and Network KiB/s.
#[must_use]
pub fn detect_ring_anomalies(
    ring: &ProcessReplayRingBuffer,
    config: &MadAnomalyConfig,
) -> Vec<MadAnomalyScore> {
    let len = ring.len();
    if len < 2 {
        return Vec::new();
    }
    let Some(latest) = ring.sample_at(len - 1) else {
        return Vec::new();
    };
    let hist_len = len - 1;
    let mut cpu_hist = Vec::with_capacity(hist_len);
    let mut mem_hist = Vec::with_capacity(hist_len);
    let mut disk_hist = Vec::with_capacity(hist_len);
    let mut net_hist = Vec::with_capacity(hist_len);

    for i in 0..hist_len {
        if let Some(s) = ring.sample_at(i) {
            cpu_hist.push(f64::from(s.cpu_total_percent));
            mem_hist.push(f64::from(s.mem_used_percent));
            disk_hist.push(f64::from(s.disk_read_mbs + s.disk_write_mbs));
            net_hist.push(f64::from(s.net_rx_kib_s + s.net_tx_kib_s));
        }
    }

    let mut scratch_vals = Vec::with_capacity(hist_len);
    let mut scratch_devs = Vec::with_capacity(hist_len);
    vec![
        score_rolling_mad_with_scratch(
            "cpu_pct",
            &cpu_hist,
            f64::from(latest.cpu_total_percent),
            config,
            &mut scratch_vals,
            &mut scratch_devs,
        ),
        score_rolling_mad_with_scratch(
            "mem_pct",
            &mem_hist,
            f64::from(latest.mem_used_percent),
            config,
            &mut scratch_vals,
            &mut scratch_devs,
        ),
        score_rolling_mad_with_scratch(
            "disk_io_mbs",
            &disk_hist,
            f64::from(latest.disk_read_mbs + latest.disk_write_mbs),
            config,
            &mut scratch_vals,
            &mut scratch_devs,
        ),
        score_rolling_mad_with_scratch(
            "net_kib_s",
            &net_hist,
            f64::from(latest.net_rx_kib_s + latest.net_tx_kib_s),
            config,
            &mut scratch_vals,
            &mut scratch_devs,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::resources::{DiskStats, ResourceSnapshot, TopProcessEntry};

    #[test]
    fn rolling_mad_detects_spikes_and_ignores_steady_or_drop() {
        let cfg = MadAnomalyConfig::default();
        let baseline: Vec<f64> = (0..30).map(|i| 18.0 + (i % 4) as f64 * 0.5).collect();

        let normal = score_rolling_mad("cpu_pct", &baseline, 19.5, &cfg);
        assert_eq!(normal.severity, MadAnomalySeverity::Normal);
        assert!(normal.modified_z.is_finite());

        let spike = score_rolling_mad("cpu_pct", &baseline, 88.0, &cfg);
        assert_eq!(spike.severity, MadAnomalySeverity::Critical);
        assert!(spike.modified_z >= cfg.critical_z_threshold);

        // Drop back to idle must NOT alert.
        let drop_val = score_rolling_mad("cpu_pct", &baseline, 2.0, &cfg);
        assert_eq!(drop_val.severity, MadAnomalySeverity::Normal);
    }

    #[test]
    fn rolling_mad_handles_zero_mad_constant_series_without_nan() {
        let cfg = MadAnomalyConfig::default();
        let constant = vec![10.0; 20];
        let tiny = score_rolling_mad("cpu_pct", &constant, 10.5, &cfg);
        assert_eq!(tiny.severity, MadAnomalySeverity::Normal);
        assert!(tiny.modified_z.is_finite());

        let burst = score_rolling_mad("cpu_pct", &constant, 45.0, &cfg);
        assert_eq!(burst.severity, MadAnomalySeverity::Critical);
        assert!(burst.modified_z.is_finite());
    }

    #[test]
    fn detect_ring_anomalies_flags_cpu_spike_in_ring_buffer() {
        let mut ring = ProcessReplayRingBuffer::new();
        for i in 0..25u32 {
            let cpu = if i == 24 { 92.0 } else { 12.0 + (i % 3) as f32 };
            ring.push_snapshot(&ResourceSnapshot {
                captured_at: Utc::now(),
                cpu_total_percent: cpu,
                cpu_per_core: vec![cpu],
                load_avg: [1.0, 1.0, 1.0],
                mem_total_bytes: 16 * 1024 * 1024 * 1024,
                mem_used_bytes: 8 * 1024 * 1024 * 1024,
                mem_available_bytes: 8 * 1024 * 1024 * 1024,
                swap_total_bytes: 0,
                swap_used_bytes: 0,
                net_rx_bytes_per_sec: 1024.0,
                net_tx_bytes_per_sec: 512.0,
                net_total_rx_bytes: 0,
                net_total_tx_bytes: 0,
                disks: vec![DiskStats {
                    name: "nvme0".into(),
                    mount_point: "/".into(),
                    total_bytes: 100,
                    available_bytes: 50,
                    read_bytes_per_sec: 0.0,
                    write_bytes_per_sec: 0.0,
                }],
                top_processes: vec![TopProcessEntry {
                    pid: 100 + i,
                    name: "rustc".into(),
                    cpu_percent: cpu,
                    mem_bytes: 1024 * 1024,
                    ..Default::default()
                }],
                process_energy: Vec::new(),
                gpu_usage_percent: None,
                cpu_temp_celsius: None,
                gpu_temp_celsius: None,
                memory_composition: None,
                cpu_core_clusters: Vec::new(),
                hardware_spec: None,
            });
        }
        let scores = detect_ring_anomalies(&ring, &MadAnomalyConfig::default());
        assert_eq!(scores.len(), 4);
        assert_eq!(scores[0].metric, "cpu_pct");
        assert_eq!(scores[0].severity, MadAnomalySeverity::Critical);
        assert_eq!(scores[1].severity, MadAnomalySeverity::Normal);
    }

    #[test]
    fn rolling_mad_uses_per_metric_floor_and_exact_select_nth_median() {
        let cfg = MadAnomalyConfig::default();
        assert_eq!(min_delta_floor_for_metric("net_kib_s", &cfg), 64.0);
        assert_eq!(min_delta_floor_for_metric("disk_io_mbs", &cfg), 1.0);
        let custom = MadAnomalyConfig {
            min_delta_floor: 5.0,
            ..cfg
        };
        assert_eq!(min_delta_floor_for_metric("net_kib_s", &custom), 5.0);
        for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let nf = MadAnomalyConfig {
                min_delta_floor: non_finite,
                ..cfg
            };
            assert_eq!(min_delta_floor_for_metric("net_kib_s", &nf), 64.0);
            assert_eq!(min_delta_floor_for_metric("custom_metric", &nf), 2.0);
        }

        let constant_net = vec![10.0; 20];
        let small_jitter = score_rolling_mad("net_kib_s", &constant_net, 25.0, &cfg);
        assert_eq!(small_jitter.severity, MadAnomalySeverity::Normal);

        let mut even = vec![9.0, 1.0, 7.0, 3.0];
        assert!((median_unsorted(&mut even) - 5.0).abs() < 1e-9);
        let mut odd = vec![9.0, 1.0, 4.0];
        assert!((median_unsorted(&mut odd) - 4.0).abs() < 1e-9);
    }
}
