//! Predictive disk-exhaustion forecasting (`M4`).
//!
//! Combines a robust **Theil-Sen median slope** estimator with an outlier-guarded **EWMA**
//! (Exponentially Weighted Moving Average) trend over timestamped volume capacity samples,
//! cross-referenced with Junk Radar [`DirGrowthRecord`] deltas to attribute top space-consuming
//! directories and estimate *"Buy +N Days"* impact for candidate reclaimable bytes.

use std::collections::BTreeMap;

use broomie_storage::DirGrowthRecord;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

const MS_PER_DAY: f64 = 86_400_000.0;
const MIN_DT_DAYS: f64 = 1e-6;
const MIN_ACTIVE_GROWTH_BYTES_PER_DAY: f64 = 1.0;
const MAX_POINTS_PER_MOUNT: usize = 256;
const DEFAULT_EWMA_HALF_LIFE_DAYS: f64 = 3.0;
const MAX_CULPRITS_PER_VOLUME: usize = 5;

/// Statistical confidence level of a volume's disk-exhaustion forecast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForecastConfidence {
    /// Insufficient history (< 3 samples or < 12h span) or highly erratic disk deltas.
    Low,
    /// Moderate history (3–6 samples or 12h–3d span) or moderate variance.
    Medium,
    /// Rich history (>= 7 samples spanning >= 3 days) with consistent trend.
    High,
}

/// Single timestamped volume utilization sample used as input to [`compute_disk_forecast`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskForecastPoint {
    /// Filesystem mount point (e.g. `"/"`, `"/home"`, `"C:\\"`).
    pub mount_point: String,
    /// Sample timestamp in UTC epoch milliseconds.
    pub timestamp_ms: i64,
    /// Used bytes on the volume at `timestamp_ms`.
    pub used_bytes: u64,
    /// Total volume capacity in bytes at `timestamp_ms`.
    pub total_bytes: u64,
}

/// Growing directory attributed from Junk Radar as a contributor to disk growth on a mount.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirGrowthCulprit {
    /// Directory path.
    pub dir_path: String,
    /// Junk Radar category (e.g. `"Cache"`, `"Logs"`, `"AI Agents"`).
    pub category: String,
    /// Current measured directory size in bytes.
    pub current_bytes: u64,
    /// Signed growth delta over the Junk Radar lookback window.
    pub delta_bytes: i64,
    /// Normalized directory growth rate in bytes per day.
    pub daily_growth_bytes: f64,
    /// Estimated share of the volume's positive daily growth (`0.0..=100.0`), if growing.
    pub share_of_growth_percent: Option<f64>,
}

/// Projected exhaustion runway improvement from reclaiming `candidate_reclaim_bytes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuyDaysReclaimEstimate {
    /// Candidate bytes that could be reclaimed on the volume.
    pub candidate_reclaim_bytes: u64,
    /// Additional days before exhaustion gained by reclaiming `candidate_reclaim_bytes`
    /// (`None` when the volume is stable or shrinking).
    pub extra_days_gained: Option<f64>,
    /// New projected `days_remaining` after reclaiming `candidate_reclaim_bytes`
    /// (`None` when the volume is stable or shrinking).
    pub projected_days_remaining: Option<f64>,
}

/// Predictive disk-exhaustion forecast for a single mounted volume.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VolumeForecast {
    /// Filesystem mount point.
    pub mount_point: String,
    /// Most recent observed used bytes.
    pub used_bytes: u64,
    /// Most recent observed total capacity in bytes.
    pub total_bytes: u64,
    /// Most recent observed free bytes (`total_bytes.saturating_sub(used_bytes)`).
    pub free_bytes: u64,
    /// Blended daily growth rate in bytes/day (negative means shrinking).
    pub daily_growth_bytes: f64,
    /// Pure Theil-Sen median pairwise slope in bytes/day.
    pub theil_sen_daily_bytes: f64,
    /// Outlier-clamped EWMA trend rate in bytes/day.
    pub ewma_daily_bytes: f64,
    /// Estimated days until exhaustion (`None` if stable or shrinking).
    pub days_remaining: Option<f64>,
    /// Confidence classification derived from sample count, time span, and slope scatter.
    pub confidence: ForecastConfidence,
    /// Number of distinct timestamp samples used after deduplication.
    pub sample_count: usize,
    /// Time span covered by samples in days.
    pub span_days: f64,
    /// Top growing Junk Radar directories mapped to this mount point.
    pub top_culprits: Vec<DirGrowthCulprit>,
    /// Optional "Buy +N Days" projection if candidate reclaim bytes were supplied.
    pub buy_days_reclaim_estimate: Option<BuyDaysReclaimEstimate>,
}

impl VolumeForecast {
    /// Computes how many extra days reclaiming `candidate_reclaim_bytes` would buy at this
    /// volume's projected `daily_growth_bytes`.
    #[must_use]
    pub fn estimate_buy_days(&self, candidate_reclaim_bytes: u64) -> BuyDaysReclaimEstimate {
        estimate_buy_days(
            self.free_bytes,
            self.daily_growth_bytes,
            candidate_reclaim_bytes,
        )
    }
}

/// Combined predictive disk-exhaustion report across all monitored volumes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskForecastReport {
    /// UTC timestamp when the forecast was computed.
    pub generated_at: DateTime<Utc>,
    /// Per-volume forecasts sorted deterministically by `mount_point`.
    pub volumes: Vec<VolumeForecast>,
    /// Mount point with the shortest finite `days_remaining`, if any volume is growing.
    pub soonest_exhaustion_mount: Option<String>,
    /// Shortest finite `days_remaining` across all volumes, if any volume is growing.
    pub min_days_remaining: Option<f64>,
}

/// Computes the "Buy +N Days" impact of reclaiming `candidate_reclaim_bytes` on a volume with
/// `free_bytes` remaining and `daily_growth_bytes` net growth rate.
#[must_use]
pub fn estimate_buy_days(
    free_bytes: u64,
    daily_growth_bytes: f64,
    candidate_reclaim_bytes: u64,
) -> BuyDaysReclaimEstimate {
    if !daily_growth_bytes.is_finite() || daily_growth_bytes <= MIN_ACTIVE_GROWTH_BYTES_PER_DAY {
        return BuyDaysReclaimEstimate {
            candidate_reclaim_bytes,
            extra_days_gained: None,
            projected_days_remaining: None,
        };
    }

    let base_days = free_bytes as f64 / daily_growth_bytes;
    let projected_free = free_bytes.saturating_add(candidate_reclaim_bytes);
    let projected_days = projected_free as f64 / daily_growth_bytes;
    let extra_days = (projected_days - base_days).max(0.0);

    BuyDaysReclaimEstimate {
        candidate_reclaim_bytes,
        extra_days_gained: Some(extra_days),
        projected_days_remaining: Some(projected_days),
    }
}

/// Computes predictive disk-exhaustion forecasts from timestamped volume history points,
/// Junk Radar directory growth records, and an optional candidate reclaim byte count applied
/// uniformly to each volume.
#[must_use]
pub fn compute_disk_forecast(
    points: &[DiskForecastPoint],
    dir_growth: &[DirGrowthRecord],
    candidate_reclaim_bytes: Option<u64>,
) -> DiskForecastReport {
    compute_disk_forecast_with_reclaim_map(
        points,
        dir_growth,
        &BTreeMap::new(),
        candidate_reclaim_bytes,
    )
}

/// Computes predictive disk-exhaustion forecasts with per-mount candidate reclaim bytes.
#[must_use]
pub fn compute_disk_forecast_with_reclaim_map(
    points: &[DiskForecastPoint],
    dir_growth: &[DirGrowthRecord],
    reclaim_by_mount: &BTreeMap<String, u64>,
    default_reclaim_bytes: Option<u64>,
) -> DiskForecastReport {
    let mut grouped: BTreeMap<String, Vec<&DiskForecastPoint>> = BTreeMap::new();
    for pt in points {
        let mount = pt.mount_point.trim();
        if mount.is_empty() {
            continue;
        }
        grouped.entry(mount.to_string()).or_default().push(pt);
    }

    let known_mounts: Vec<String> = grouped.keys().cloned().collect();
    let culprits_by_mount = group_culprits_by_mount(dir_growth, &known_mounts);

    let mut volumes = Vec::with_capacity(grouped.len());
    for (mount, raw_points) in grouped {
        let reclaim = reclaim_by_mount
            .get(&mount)
            .copied()
            .or(default_reclaim_bytes);
        let raw_culprits = culprits_by_mount
            .get(&mount)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        volumes.push(forecast_single_volume(
            mount,
            raw_points,
            raw_culprits,
            reclaim,
        ));
    }

    let mut soonest_mount: Option<String> = None;
    let mut min_days: Option<f64> = None;
    for vol in &volumes {
        if let Some(days) = vol.days_remaining
            && days.is_finite()
            && min_days.is_none_or(|cur| days < cur)
        {
            min_days = Some(days);
            soonest_mount = Some(vol.mount_point.clone());
        }
    }

    DiskForecastReport {
        generated_at: Utc::now(),
        volumes,
        soonest_exhaustion_mount: soonest_mount,
        min_days_remaining: min_days,
    }
}

fn forecast_single_volume(
    mount_point: String,
    mut raw_points: Vec<&DiskForecastPoint>,
    raw_culprits: &[&DirGrowthRecord],
    candidate_reclaim_bytes: Option<u64>,
) -> VolumeForecast {
    raw_points.sort_by_key(|p| p.timestamp_ms);

    // Deduplicate identical timestamps, keeping the latest record for each timestamp.
    let mut deduped: Vec<&DiskForecastPoint> = Vec::with_capacity(raw_points.len());
    for pt in raw_points {
        if let Some(last) = deduped.last_mut()
            && last.timestamp_ms == pt.timestamp_ms
        {
            *last = pt;
            continue;
        }
        deduped.push(pt);
    }

    if deduped.len() > MAX_POINTS_PER_MOUNT {
        let start = deduped.len() - MAX_POINTS_PER_MOUNT;
        deduped.drain(..start);
    }

    let sample_count = deduped.len();
    let Some(latest) = deduped.last().copied() else {
        return VolumeForecast {
            mount_point,
            used_bytes: 0,
            total_bytes: 0,
            free_bytes: 0,
            daily_growth_bytes: 0.0,
            theil_sen_daily_bytes: 0.0,
            ewma_daily_bytes: 0.0,
            days_remaining: None,
            confidence: ForecastConfidence::Low,
            sample_count: 0,
            span_days: 0.0,
            top_culprits: Vec::new(),
            buy_days_reclaim_estimate: candidate_reclaim_bytes
                .map(|b| estimate_buy_days(0, 0.0, b)),
        };
    };

    let used_bytes = latest.used_bytes;
    let total_bytes = latest.total_bytes;
    let free_bytes = total_bytes.saturating_sub(used_bytes);

    if deduped.len() < 2 {
        let top_culprits = build_top_culprits(raw_culprits, 0.0);
        return VolumeForecast {
            mount_point,
            used_bytes,
            total_bytes,
            free_bytes,
            daily_growth_bytes: 0.0,
            theil_sen_daily_bytes: 0.0,
            ewma_daily_bytes: 0.0,
            days_remaining: None,
            confidence: ForecastConfidence::Low,
            sample_count,
            span_days: 0.0,
            top_culprits,
            buy_days_reclaim_estimate: candidate_reclaim_bytes
                .map(|b| estimate_buy_days(free_bytes, 0.0, b)),
        };
    }

    let t0_ms = deduped[0].timestamp_ms;
    let t_last_ms = latest.timestamp_ms;
    let span_days = ((t_last_ms - t0_ms) as f64 / MS_PER_DAY).max(0.0);

    // Compute all pairwise Theil-Sen slopes in bytes/day.
    let n = deduped.len();
    let mut slopes = Vec::with_capacity(n * n.saturating_sub(1) / 2);
    for i in 0..n {
        for j in (i + 1)..n {
            let dt_days = (deduped[j].timestamp_ms - deduped[i].timestamp_ms) as f64 / MS_PER_DAY;
            if dt_days <= MIN_DT_DAYS {
                continue;
            }
            let dy = deduped[j].used_bytes as f64 - deduped[i].used_bytes as f64;
            let slope = dy / dt_days;
            if slope.is_finite() {
                slopes.push(slope);
            }
        }
    }

    let theil_sen = median_in_place(&mut slopes).unwrap_or(0.0);
    let mut abs_devs: Vec<f64> = slopes.iter().map(|s| (s - theil_sen).abs()).collect();
    let mad = median_in_place(&mut abs_devs).unwrap_or(0.0);

    // Compute consecutive-interval EWMA trend and track recent positive run length.
    let mut ewma_opt: Option<f64> = None;
    let mut recent_positive_run: usize = 0;
    for pair in deduped.windows(2) {
        let dt_days = (pair[1].timestamp_ms - pair[0].timestamp_ms) as f64 / MS_PER_DAY;
        if dt_days <= MIN_DT_DAYS {
            continue;
        }
        let dy = pair[1].used_bytes as f64 - pair[0].used_bytes as f64;
        let rate = dy / dt_days;
        if !rate.is_finite() {
            continue;
        }
        if rate > MIN_ACTIVE_GROWTH_BYTES_PER_DAY {
            recent_positive_run += 1;
        } else {
            recent_positive_run = 0;
        }
        let alpha = (1.0 - (-dt_days / DEFAULT_EWMA_HALF_LIFE_DAYS).exp()).clamp(0.15, 0.70);
        ewma_opt = Some(match ewma_opt {
            None => rate,
            Some(prev) => alpha * rate + (1.0 - alpha) * prev,
        });
    }
    let raw_ewma = ewma_opt.unwrap_or(theil_sen);

    // Outlier guard: clamp EWMA inside a robust MAD band around Theil-Sen when >= 3 slopes exist,
    // and ignore a lone terminal spike on an otherwise flat/shrinking disk.
    let ewma_clamped = if slopes.len() >= 3 {
        let band = (mad * 3.0).max(theil_sen.abs() * 0.5).max(1024.0 * 1024.0);
        raw_ewma.clamp(theil_sen - band, theil_sen + band)
    } else {
        raw_ewma
    };

    let daily_growth_bytes =
        if theil_sen <= MIN_ACTIVE_GROWTH_BYTES_PER_DAY && recent_positive_run < 2 {
            theil_sen
        } else {
            0.70 * theil_sen + 0.30 * ewma_clamped
        };

    let days_remaining = if !daily_growth_bytes.is_finite()
        || daily_growth_bytes <= MIN_ACTIVE_GROWTH_BYTES_PER_DAY
    {
        None
    } else if free_bytes == 0 {
        Some(0.0)
    } else {
        Some(free_bytes as f64 / daily_growth_bytes)
    };

    let confidence = classify_confidence(
        sample_count,
        span_days,
        daily_growth_bytes,
        mad,
        total_bytes,
    );
    let top_culprits = build_top_culprits(raw_culprits, daily_growth_bytes);
    let buy_days_reclaim_estimate =
        candidate_reclaim_bytes.map(|b| estimate_buy_days(free_bytes, daily_growth_bytes, b));

    VolumeForecast {
        mount_point,
        used_bytes,
        total_bytes,
        free_bytes,
        daily_growth_bytes,
        theil_sen_daily_bytes: theil_sen,
        ewma_daily_bytes: ewma_clamped,
        days_remaining,
        confidence,
        sample_count,
        span_days,
        top_culprits,
        buy_days_reclaim_estimate,
    }
}

fn classify_confidence(
    sample_count: usize,
    span_days: f64,
    daily_growth_bytes: f64,
    mad: f64,
    total_bytes: u64,
) -> ForecastConfidence {
    if sample_count < 3 || span_days < 0.5 {
        return ForecastConfidence::Low;
    }

    let capacity_floor = (total_bytes as f64) * 0.05;
    let high_noise_limit = (daily_growth_bytes.abs() * 2.0)
        .max(capacity_floor)
        .max(100.0 * 1024.0 * 1024.0);
    if mad > high_noise_limit {
        return ForecastConfidence::Low;
    }

    if sample_count >= 7 && span_days >= 3.0 {
        let tight_noise_limit = (daily_growth_bytes.abs() * 0.5).max(10.0 * 1024.0 * 1024.0);
        if mad <= tight_noise_limit {
            return ForecastConfidence::High;
        }
    }

    ForecastConfidence::Medium
}

fn median_in_place(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) * 0.5)
    }
}

fn normalize_mount_for_prefix(mount: &str) -> String {
    let trimmed = mount.trim();
    if trimmed == "/" {
        return "/".to_string();
    }
    let stripped = trimmed.trim_end_matches(['/', '\\']);
    if stripped.is_empty() {
        trimmed.to_string()
    } else {
        stripped.to_string()
    }
}

fn mount_matches_path(mount: &str, dir_path: &str) -> bool {
    let norm_mount = normalize_mount_for_prefix(mount);
    let norm_path = dir_path.trim();
    if norm_mount == "/" {
        return norm_path.starts_with('/');
    }
    if norm_path == norm_mount {
        return true;
    }
    if let Some(rest) = norm_path.strip_prefix(&norm_mount) {
        return rest.starts_with('/') || rest.starts_with('\\');
    }
    // Windows drive-letter mount e.g. "C:\" vs "C:\Users\..."
    if norm_mount.ends_with(':') {
        let upper_mount = norm_mount.to_ascii_lowercase();
        let lower_path = norm_path.to_ascii_lowercase();
        if let Some(rest) = lower_path.strip_prefix(&upper_mount) {
            return rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/');
        }
    }
    false
}

fn group_culprits_by_mount<'a>(
    dir_growth: &'a [DirGrowthRecord],
    mounts: &[String],
) -> BTreeMap<String, Vec<&'a DirGrowthRecord>> {
    let mut out: BTreeMap<String, Vec<&'a DirGrowthRecord>> = BTreeMap::new();
    if mounts.is_empty() || dir_growth.is_empty() {
        return out;
    }

    for rec in dir_growth {
        if rec.delta_bytes <= 0 {
            continue;
        }
        let best_mount = mounts
            .iter()
            .filter(|m| mount_matches_path(m, &rec.dir_path))
            .max_by_key(|m| m.len())
            .or_else(|| (mounts.len() == 1).then_some(&mounts[0]));
        if let Some(m) = best_mount {
            out.entry(m.clone()).or_default().push(rec);
        }
    }
    out
}

fn build_top_culprits(
    records: &[&DirGrowthRecord],
    volume_daily_growth: f64,
) -> Vec<DirGrowthCulprit> {
    let mut culprits: Vec<DirGrowthCulprit> = records
        .iter()
        .filter(|r| r.delta_bytes > 0)
        .map(|rec| {
            let dt_days = ((rec.current_at - rec.baseline_at).num_milliseconds() as f64
                / MS_PER_DAY)
                .max(1.0 / 24.0);
            let daily_growth_bytes = rec.delta_bytes as f64 / dt_days;
            let share_of_growth_percent = if volume_daily_growth > MIN_ACTIVE_GROWTH_BYTES_PER_DAY {
                Some((daily_growth_bytes / volume_daily_growth * 100.0).clamp(0.0, 100.0))
            } else {
                None
            };
            DirGrowthCulprit {
                dir_path: rec.dir_path.clone(),
                category: rec.category.clone(),
                current_bytes: rec.current_bytes,
                delta_bytes: rec.delta_bytes,
                daily_growth_bytes,
                share_of_growth_percent,
            }
        })
        .collect();

    culprits.sort_by(|a, b| {
        b.daily_growth_bytes
            .total_cmp(&a.daily_growth_bytes)
            .then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
            .then_with(|| a.dir_path.cmp(&b.dir_path))
    });
    culprits.truncate(MAX_CULPRITS_PER_VOLUME);
    culprits
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn mk_points(mount: &str, total_gib: u64, used_gibs_per_day: &[u64]) -> Vec<DiskForecastPoint> {
        let t0 = 1_700_000_000_000_i64;
        used_gibs_per_day
            .iter()
            .enumerate()
            .map(|(day, used_gib)| DiskForecastPoint {
                mount_point: mount.to_string(),
                timestamp_ms: t0 + (day as i64) * 86_400_000,
                used_bytes: used_gib * GIB,
                total_bytes: total_gib * GIB,
            })
            .collect()
    }

    #[test]
    fn forecast_linear_growth_high_confidence_culprits_and_buy_days() {
        // 100 GiB disk growing steadily by 2 GiB/day over 8 days -> 84 GiB used, 16 GiB free => 8 days remaining.
        let pts = mk_points("/", 100, &[70, 72, 74, 76, 78, 80, 82, 84]);
        let now = Utc::now();
        let growth = vec![
            DirGrowthRecord {
                dir_path: "/var/log/journal".to_string(),
                category: "Logs".to_string(),
                baseline_bytes: 2 * GIB,
                current_bytes: 10 * GIB,
                delta_bytes: (8 * GIB) as i64,
                baseline_at: now - Duration::days(7),
                current_at: now,
            },
            DirGrowthRecord {
                dir_path: "/home/user/.cache/cargo".to_string(),
                category: "Cache".to_string(),
                baseline_bytes: GIB,
                current_bytes: 4 * GIB,
                delta_bytes: (3 * GIB) as i64,
                baseline_at: now - Duration::days(7),
                current_at: now,
            },
        ];

        let report = compute_disk_forecast(&pts, &growth, Some(10 * GIB));
        assert_eq!(report.volumes.len(), 1);
        let vol = &report.volumes[0];
        assert_eq!(vol.mount_point, "/");
        assert_eq!(vol.confidence, ForecastConfidence::High);
        assert_eq!(vol.free_bytes, 16 * GIB);
        assert!(
            (vol.daily_growth_bytes - (2 * GIB) as f64).abs() < 1e-3,
            "expected ~2 GiB/day, got {}",
            vol.daily_growth_bytes
        );
        let days = vol.days_remaining.unwrap_or(0.0);
        assert!((days - 8.0).abs() < 1e-3, "expected 8.0 days, got {days}");
        assert_eq!(report.soonest_exhaustion_mount.as_deref(), Some("/"));
        assert!((report.min_days_remaining.unwrap_or(0.0) - 8.0).abs() < 1e-3);

        // Culprits ranked by growth rate descending.
        assert_eq!(vol.top_culprits.len(), 2);
        assert_eq!(vol.top_culprits[0].dir_path, "/var/log/journal");
        assert!(vol.top_culprits[0].share_of_growth_percent.is_some());

        // Buy +N Days: 10 GiB reclaim at 2 GiB/day => +5.0 extra days, 13.0 total days remaining.
        let buy = vol.buy_days_reclaim_estimate.as_ref();
        assert!(buy.is_some());
        if let Some(buy) = buy {
            assert_eq!(buy.candidate_reclaim_bytes, 10 * GIB);
            assert!((buy.extra_days_gained.unwrap_or(0.0) - 5.0).abs() < 1e-3);
            assert!((buy.projected_days_remaining.unwrap_or(0.0) - 13.0).abs() < 1e-3);
        }
    }

    #[test]
    fn forecast_handles_stable_and_shrinking_disks() {
        let stable = mk_points("/data", 200, &[50, 50, 50, 50, 50]);
        let shrinking = mk_points("/tmp", 100, &[60, 55, 50, 45, 40]);
        let mut pts = stable;
        pts.extend(shrinking);

        let report = compute_disk_forecast(&pts, &[], Some(5 * GIB));
        assert_eq!(report.volumes.len(), 2);
        assert_eq!(report.soonest_exhaustion_mount, None);
        assert_eq!(report.min_days_remaining, None);

        for vol in &report.volumes {
            assert_eq!(vol.days_remaining, None);
            if let Some(buy) = &vol.buy_days_reclaim_estimate {
                assert_eq!(buy.extra_days_gained, None);
                assert_eq!(buy.projected_days_remaining, None);
            }
        }
    }

    #[test]
    fn forecast_insufficient_history_returns_low_confidence() {
        let one_pt = mk_points("/", 100, &[40]);
        let r1 = compute_disk_forecast(&one_pt, &[], None);
        assert_eq!(r1.volumes[0].confidence, ForecastConfidence::Low);
        assert_eq!(r1.volumes[0].days_remaining, None);

        let two_pts = mk_points("/", 100, &[40, 42]);
        let r2 = compute_disk_forecast(&two_pts, &[], None);
        assert_eq!(r2.volumes[0].confidence, ForecastConfidence::Low);
    }

    #[test]
    fn forecast_theil_sen_resists_outlier_spikes() {
        // Steady 1 GiB/day growth with a huge +70 GiB transient spike on day 4 that disappears on day 5.
        let pts = mk_points("/", 200, &[100, 101, 102, 103, 173, 105, 106, 107]);
        let report = compute_disk_forecast(&pts, &[], None);
        let vol = &report.volumes[0];

        assert!(
            (vol.theil_sen_daily_bytes - GIB as f64).abs() < 1e-3,
            "Theil-Sen slope should stay 1 GiB/day despite outlier, got {}",
            vol.theil_sen_daily_bytes
        );
        // Blended slope should remain positive and close to ~1 GiB/day (never negative or huge).
        assert!(
            vol.daily_growth_bytes > 0.4 * GIB as f64 && vol.daily_growth_bytes < 1.6 * GIB as f64,
            "blended slope distorted by outlier: {}",
            vol.daily_growth_bytes
        );
        assert!(vol.days_remaining.is_some());

        // Single terminal spike on a flat disk must not trigger false exhaustion.
        let terminal_spike = mk_points("/var", 200, &[50, 50, 50, 50, 110]);
        let r_spike = compute_disk_forecast(&terminal_spike, &[], None);
        assert_eq!(r_spike.volumes[0].days_remaining, None);
    }

    #[test]
    fn forecast_longest_prefix_maps_culprits_to_correct_mount() {
        let mut pts = mk_points("/", 100, &[20, 21, 22, 23]);
        pts.extend(mk_points("/home", 500, &[100, 102, 104, 106]));

        let now = Utc::now();
        let growth = vec![
            DirGrowthRecord {
                dir_path: "/home/alice/.cache".to_string(),
                category: "Cache".to_string(),
                baseline_bytes: GIB,
                current_bytes: 5 * GIB,
                delta_bytes: (4 * GIB) as i64,
                baseline_at: now - Duration::days(2),
                current_at: now,
            },
            DirGrowthRecord {
                dir_path: "/var/log".to_string(),
                category: "Logs".to_string(),
                baseline_bytes: GIB,
                current_bytes: 2 * GIB,
                delta_bytes: GIB as i64,
                baseline_at: now - Duration::days(2),
                current_at: now,
            },
        ];

        let report = compute_disk_forecast(&pts, &growth, None);
        let root_vol = report.volumes.iter().find(|v| v.mount_point == "/");
        let home_vol = report.volumes.iter().find(|v| v.mount_point == "/home");
        assert!(root_vol.is_some());
        assert!(home_vol.is_some());
        if let (Some(r), Some(h)) = (root_vol, home_vol) {
            assert_eq!(r.top_culprits.len(), 1);
            assert_eq!(r.top_culprits[0].dir_path, "/var/log");
            assert_eq!(h.top_culprits.len(), 1);
            assert_eq!(h.top_culprits[0].dir_path, "/home/alice/.cache");
        }
    }
}
