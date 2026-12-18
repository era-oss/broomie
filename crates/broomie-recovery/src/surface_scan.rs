//! Strictly Read-Only (`O_RDONLY`) Sequential Sector Surface Read-Latency Heatmap Profiler.
//!
//! Profiles read latency across sequential bins of a block device, disk image, or [`ReadAt`]
//! source without ever writing a single byte to the media:
//! - Buckets each bin into `<50ms` (Healthy), `50ms..200ms` (Moderate), `200ms..=1s` (SlowWeak),
//!   or `>1s` / EIO (Critical).
//! - Enforces mandatory thermal pause when drive temperature exceeds `55°C`, resuming only
//!   after cooling to `<=48°C` (or aborting immediately on cancellation).

use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::io_engine::{ReadAt, SourceFile};
use crate::model::RecoveryError;

/// Default sequential read block size per surface-scan probe (1 MiB).
pub const DEFAULT_SURFACE_SCAN_CHUNK_BYTES: usize = 1024 * 1024;
/// Default number of heatmap bins emitted across the profiled range.
pub const DEFAULT_SURFACE_SCAN_BINS: usize = 128;
/// Default thermal pause threshold in degrees Celsius (`> 55.0 °C`).
pub const DEFAULT_SURFACE_THERMAL_PAUSE_C: f32 = 55.0;
/// Default thermal resume threshold in degrees Celsius (`<= 48.0 °C`).
pub const DEFAULT_SURFACE_THERMAL_RESUME_C: f32 = 48.0;

/// Latency classification bucket for sequential read-latency surface profiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceLatencyBucket {
    /// Read completed in `< 50 ms`.
    Healthy,
    /// Read completed in `50 ms .. 200 ms`.
    Moderate,
    /// Read completed in `200 ms ..= 1000 ms` (slow/weak sector region).
    SlowWeak,
    /// Read took `> 1000 ms` or returned an I/O error (`EIO`).
    Critical,
}

impl SurfaceLatencyBucket {
    /// Classifies a measured read duration and error status into a [`SurfaceLatencyBucket`].
    #[must_use]
    pub const fn classify(latency_ms: f64, had_error: bool) -> Self {
        if had_error || latency_ms > 1000.0 {
            Self::Critical
        } else if latency_ms >= 200.0 {
            Self::SlowWeak
        } else if latency_ms >= 50.0 {
            Self::Moderate
        } else {
            Self::Healthy
        }
    }
}

/// Configuration for [`profile_surface_read_latency`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceScanOptions {
    /// Start byte offset in the source (default `0`).
    pub start_offset: u64,
    /// Maximum byte span to profile (`None` = entire source length).
    pub max_bytes: Option<u64>,
    /// Read buffer size per sequential probe (clamped to `4096..=16 MiB`).
    pub chunk_bytes: usize,
    /// Number of aggregated heatmap bins to emit (`1..=512`).
    pub target_bins: usize,
    /// Mandatory thermal pause threshold (`> 55°C` by default).
    pub thermal_pause_c: f32,
    /// Mandatory thermal resume threshold (`<= 48°C` by default).
    pub thermal_resume_c: f32,
}

impl Default for SurfaceScanOptions {
    fn default() -> Self {
        Self {
            start_offset: 0,
            max_bytes: None,
            chunk_bytes: DEFAULT_SURFACE_SCAN_CHUNK_BYTES,
            target_bins: DEFAULT_SURFACE_SCAN_BINS,
            thermal_pause_c: DEFAULT_SURFACE_THERMAL_PAUSE_C,
            thermal_resume_c: DEFAULT_SURFACE_THERMAL_RESUME_C,
        }
    }
}

/// Aggregated surface read-latency heatmap bin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceScanBin {
    /// Zero-based bin index.
    pub bin_index: usize,
    /// Starting byte offset of this bin.
    pub offset: u64,
    /// Byte length covered by this bin.
    pub length: u64,
    /// Maximum observed read latency in milliseconds for chunks inside this bin.
    pub max_latency_ms: f64,
    /// Mean read latency in milliseconds for chunks inside this bin.
    pub avg_latency_ms: f64,
    /// Worst latency bucket observed in this bin.
    pub bucket: SurfaceLatencyBucket,
    /// Number of I/O read errors (`EIO`) observed in this bin.
    pub error_count: u64,
}

/// Read-only sequential surface read-latency profile report (`0` bytes written).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceScanReport {
    /// Source device or image path label.
    pub source_label: String,
    /// Total source length in bytes.
    pub source_bytes: u64,
    /// Total bytes sequentially read before completion or cancellation.
    pub scanned_bytes: u64,
    /// Count of bins in the `< 50 ms` healthy bucket.
    pub healthy_bins: usize,
    /// Count of bins in the `50 ms .. 200 ms` moderate bucket.
    pub moderate_bins: usize,
    /// Count of bins in the `200 ms ..= 1000 ms` slow/weak bucket.
    pub slow_weak_bins: usize,
    /// Count of bins in the `> 1000 ms` or EIO critical bucket.
    pub critical_bins: usize,
    /// Global maximum single-chunk read latency in milliseconds.
    pub max_latency_ms: f64,
    /// Global average single-chunk read latency in milliseconds.
    pub avg_latency_ms: f64,
    /// 95th-percentile single-chunk read latency in milliseconds.
    pub p95_latency_ms: f64,
    /// Number of mandatory thermal pauses triggered (`> 55°C` -> cooled `<= 48°C`).
    pub thermal_pauses: u32,
    /// Peak observed drive temperature in degrees Celsius, if thermal telemetry was available.
    pub peak_temp_c: Option<f32>,
    /// `true` if cancelled via [`CancellationToken`] before completing the span.
    pub cancelled: bool,
    /// Strictly read-only attestation (`O_RDONLY`, 0 bytes written).
    pub read_only_attested: bool,
    /// Ordered heatmap bins across the scanned range.
    pub bins: Vec<SurfaceScanBin>,
}

/// Profiles sequential read latency of an on-disk device or disk image opened strictly `O_RDONLY`.
pub fn profile_surface_read_latency_path(
    source_path: &Path,
    options: &SurfaceScanOptions,
    cancel: &CancellationToken,
) -> Result<SurfaceScanReport, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }
    let source = SourceFile::open(source_path)?;
    let label = source_path.display().to_string();
    profile_surface_read_latency_with_hooks(
        &source,
        &label,
        options,
        cancel,
        &mut || None,
        &mut |_temp| !cancel.is_cancelled(),
        &mut |_read_len, elapsed| elapsed.as_secs_f64() * 1000.0,
    )
}

/// Profiles sequential read latency against any cursor-independent [`ReadAt`] handle using
/// caller-supplied thermal telemetry (optional) and default wall-clock timing.
pub fn profile_surface_read_latency(
    reader: &dyn ReadAt,
    source_label: &str,
    options: &SurfaceScanOptions,
    cancel: &CancellationToken,
    mut read_temp_c: impl FnMut() -> Option<f32>,
) -> Result<SurfaceScanReport, RecoveryError> {
    profile_surface_read_latency_with_hooks(
        reader,
        source_label,
        options,
        cancel,
        &mut read_temp_c,
        &mut |_temp| {
            // Bounded cool-down wait while remaining responsive to cancellation.
            for _ in 0..10 {
                if cancel.is_cancelled() {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            !cancel.is_cancelled()
        },
        &mut |_read_len, elapsed| elapsed.as_secs_f64() * 1000.0,
    )
}

/// Deterministic hook-injectable surface latency profiler used by both production code and
/// mock-clock/mock-thermal unit tests (zero bare `sleep` in tests).
pub fn profile_surface_read_latency_with_hooks(
    reader: &dyn ReadAt,
    source_label: &str,
    options: &SurfaceScanOptions,
    cancel: &CancellationToken,
    read_temp_c: &mut dyn FnMut() -> Option<f32>,
    wait_cooldown: &mut dyn FnMut(f32) -> bool,
    measure_latency_ms: &mut dyn FnMut(usize, Duration) -> f64,
) -> Result<SurfaceScanReport, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }

    let source_bytes = reader.len()?;
    let start = options.start_offset.min(source_bytes);
    let available = source_bytes.saturating_sub(start);
    let span = options.max_bytes.map_or(available, |m| m.min(available));
    let chunk_bytes = options.chunk_bytes.clamp(4096, 16 * 1024 * 1024);
    let target_bins = options.target_bins.clamp(1, 512);
    let pause_c = options.thermal_pause_c;
    let resume_c = options.thermal_resume_c.min(pause_c);

    if span == 0 {
        return Ok(SurfaceScanReport {
            source_label: source_label.to_string(),
            source_bytes,
            scanned_bytes: 0,
            healthy_bins: 0,
            moderate_bins: 0,
            slow_weak_bins: 0,
            critical_bins: 0,
            max_latency_ms: 0.0,
            avg_latency_ms: 0.0,
            p95_latency_ms: 0.0,
            thermal_pauses: 0,
            peak_temp_c: read_temp_c(),
            cancelled: false,
            read_only_attested: true,
            bins: Vec::new(),
        });
    }

    let total_chunks = span.div_ceil(chunk_bytes as u64).max(1);
    let bin_count = usize::try_from(total_chunks)
        .unwrap_or(target_bins)
        .min(target_bins)
        .max(1);
    let bin_span = span.div_ceil(bin_count as u64).max(1);

    let mut bin_acc: Vec<(u64, u64, f64, f64, u64, SurfaceLatencyBucket)> =
        Vec::with_capacity(bin_count);
    for idx in 0..bin_count {
        let bin_off = start.saturating_add((idx as u64).saturating_mul(bin_span));
        let bin_len = start
            .saturating_add(span)
            .saturating_sub(bin_off)
            .min(bin_span);
        bin_acc.push((bin_off, bin_len, 0.0, 0.0, 0, SurfaceLatencyBucket::Healthy));
    }

    let mut buf = vec![0u8; chunk_bytes];
    let mut all_latencies: Vec<f64> = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut thermal_pauses = 0u32;
    let mut peak_temp_c: Option<f32> = None;
    let mut cancelled = false;
    let mut offset = start;
    let end = start.saturating_add(span);

    // Track per-bin chunk counts separately to compute exact means.
    let mut bin_samples = vec![0u64; bin_count];

    while offset < end {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        if let Some(temp) = read_temp_c() {
            peak_temp_c = Some(peak_temp_c.map_or(temp, |p| p.max(temp)));
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            if temp > pause_c {
                thermal_pauses = thermal_pauses.saturating_add(1);
                let mut cur_temp = temp;
                while cur_temp > resume_c {
                    if cancel.is_cancelled() || !wait_cooldown(cur_temp) {
                        cancelled = true;
                        break;
                    }
                    match read_temp_c() {
                        Some(next_temp) => {
                            peak_temp_c = Some(peak_temp_c.map_or(next_temp, |p| p.max(next_temp)));
                            cur_temp = next_temp;
                        }
                        None => break,
                    }
                }
                if cancelled {
                    break;
                }
            }
        }

        let to_read = usize::try_from(end.saturating_sub(offset))
            .unwrap_or(chunk_bytes)
            .min(chunk_bytes);
        let t0 = Instant::now();
        let read_res = reader.read_exact_or_eof(offset, &mut buf[..to_read]);
        let elapsed = t0.elapsed();

        let (bytes_read, had_error) = match read_res {
            Ok(n) => (n, false),
            Err(_) => (0, true),
        };
        let latency_ms = measure_latency_ms(bytes_read.max(to_read), elapsed);
        let bucket = SurfaceLatencyBucket::classify(latency_ms, had_error);
        all_latencies.push(latency_ms);

        let rel = offset.saturating_sub(start);
        let bin_idx = usize::try_from(rel / bin_span)
            .unwrap_or(bin_count - 1)
            .min(bin_count - 1);

        let acc = &mut bin_acc[bin_idx];
        acc.2 = acc.2.max(latency_ms);
        acc.3 += latency_ms;
        if had_error {
            acc.4 = acc.4.saturating_add(1);
        }
        if bucket > acc.5 {
            acc.5 = bucket;
        }
        bin_samples[bin_idx] = bin_samples[bin_idx].saturating_add(1);

        let advance = if bytes_read > 0 {
            bytes_read as u64
        } else {
            to_read as u64
        };
        scanned_bytes = scanned_bytes.saturating_add(advance);
        offset = offset.saturating_add(advance);
    }

    let mut bins = Vec::with_capacity(bin_count);
    let mut healthy_bins = 0usize;
    let mut moderate_bins = 0usize;
    let mut slow_weak_bins = 0usize;
    let mut critical_bins = 0usize;

    for (idx, ((bin_off, bin_len, max_lat, sum_lat, err_cnt, bucket), count)) in
        bin_acc.into_iter().zip(bin_samples).enumerate()
    {
        if count == 0 {
            continue;
        }
        match bucket {
            SurfaceLatencyBucket::Healthy => healthy_bins += 1,
            SurfaceLatencyBucket::Moderate => moderate_bins += 1,
            SurfaceLatencyBucket::SlowWeak => slow_weak_bins += 1,
            SurfaceLatencyBucket::Critical => critical_bins += 1,
        }
        bins.push(SurfaceScanBin {
            bin_index: idx,
            offset: bin_off,
            length: bin_len,
            max_latency_ms: max_lat,
            avg_latency_ms: sum_lat / (count as f64),
            bucket,
            error_count: err_cnt,
        });
    }

    let max_latency_ms = all_latencies.iter().copied().fold(0.0_f64, f64::max);
    let avg_latency_ms = if all_latencies.is_empty() {
        0.0
    } else {
        all_latencies.iter().sum::<f64>() / (all_latencies.len() as f64)
    };
    let p95_latency_ms = if all_latencies.is_empty() {
        0.0
    } else {
        all_latencies.sort_by(|a, b| a.total_cmp(b));
        let p95_idx = ((all_latencies.len() - 1) * 95) / 100;
        all_latencies[p95_idx]
    };

    Ok(SurfaceScanReport {
        source_label: source_label.to_string(),
        source_bytes,
        scanned_bytes,
        healthy_bins,
        moderate_bins,
        slow_weak_bins,
        critical_bins,
        max_latency_ms,
        avg_latency_ms,
        p95_latency_ms,
        thermal_pauses,
        peak_temp_c,
        cancelled,
        read_only_attested: true,
        bins,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::io_engine::MemorySource;

    struct FaultyMockReader {
        data: Vec<u8>,
        fail_offset: u64,
    }

    impl ReadAt for FaultyMockReader {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if offset >= self.fail_offset && offset < self.fail_offset + 4096 {
                return Err(std::io::Error::other("simulated EIO"));
            }
            let start = usize::try_from(offset).unwrap_or(self.data.len());
            if start >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&self.data[start..start + n]);
            Ok(n)
        }

        fn len(&self) -> std::io::Result<u64> {
            Ok(self.data.len() as u64)
        }
    }

    #[test]
    fn surface_scan_buckets_latencies_handles_eio_and_thermal_pause_without_sleep()
    -> Result<(), Box<dyn std::error::Error>> {
        let reader = FaultyMockReader {
            data: vec![0xA5u8; 32 * 1024],
            fail_offset: 24 * 1024,
        };
        let cancel = CancellationToken::new();
        let temps = [42.0_f32, 57.5, 52.0, 47.5, 46.0];
        let temp_idx = Cell::new(0usize);
        let chunk_idx = Cell::new(0usize);

        let opts = SurfaceScanOptions {
            start_offset: 0,
            max_bytes: None,
            chunk_bytes: 4096,
            target_bins: 8,
            thermal_pause_c: 55.0,
            thermal_resume_c: 48.0,
        };

        let report = profile_surface_read_latency_with_hooks(
            &reader,
            "/dev/mock0",
            &opts,
            &cancel,
            &mut || {
                let idx = temp_idx.get();
                temp_idx.set(idx + 1);
                Some(temps[idx.min(temps.len() - 1)])
            },
            &mut |_temp| true,
            &mut |_len, _dur| {
                let c = chunk_idx.get();
                chunk_idx.set(c + 1);
                match c {
                    0..=2 => 12.0,  // Healthy (<50ms)
                    3 => 120.0,     // Moderate (50..200ms)
                    4..=5 => 450.0, // Slow/Weak (200ms..1s)
                    _ => 15.0,      // chunk 6 fails with EIO -> Critical
                }
            },
        )?;

        assert!(report.read_only_attested);
        assert!(!report.cancelled);
        assert_eq!(report.scanned_bytes, 32 * 1024);
        assert_eq!(report.thermal_pauses, 1);
        assert_eq!(report.peak_temp_c, Some(57.5));
        assert_eq!(report.healthy_bins, 4);
        assert_eq!(report.moderate_bins, 1);
        assert_eq!(report.slow_weak_bins, 2);
        assert_eq!(report.critical_bins, 1);
        assert_eq!(report.bins[6].error_count, 1);
        assert_eq!(report.bins[6].bucket, SurfaceLatencyBucket::Critical);
        Ok(())
    }

    #[test]
    fn surface_scan_cancels_promptly_mid_scan_and_during_thermal_pause()
    -> Result<(), Box<dyn std::error::Error>> {
        let reader = MemorySource::new(vec![0u8; 64 * 1024]);
        let cancel = CancellationToken::new();
        let reads = AtomicUsize::new(0);
        let opts = SurfaceScanOptions {
            chunk_bytes: 4096,
            target_bins: 16,
            ..SurfaceScanOptions::default()
        };

        let report = profile_surface_read_latency_with_hooks(
            &reader,
            "mem://cancel",
            &opts,
            &cancel,
            &mut || {
                let n = reads.fetch_add(1, Ordering::Relaxed);
                if n >= 2 {
                    cancel.cancel();
                }
                Some(40.0)
            },
            &mut |_| true,
            &mut |_, _| 5.0,
        )?;
        assert!(report.cancelled);
        assert_eq!(report.scanned_bytes, 8192);

        // Also test cancellation during thermal cooldown loop.
        let hot_cancel = CancellationToken::new();
        let report_hot = profile_surface_read_latency_with_hooks(
            &reader,
            "mem://hot",
            &opts,
            &hot_cancel,
            &mut || Some(60.0),
            &mut |_| {
                hot_cancel.cancel();
                false
            },
            &mut |_, _| 5.0,
        )?;
        assert!(report_hot.cancelled);
        assert_eq!(report_hot.thermal_pauses, 1);
        assert_eq!(report_hot.scanned_bytes, 0);
        Ok(())
    }
}
