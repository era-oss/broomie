use std::borrow::Cow;
use std::collections::HashMap;
use std::time::Instant;

use broomie_platform::ProcessInfo;
use broomie_storage::ProcessWriteSample;
use chrono::Utc;

/// Default minimum byte write delta required before a sample is emitted for a tick.
pub const DEFAULT_MIN_WRITE_DELTA_BYTES: u64 = 1024;
/// Default maximum number of top-writer samples emitted per polling tick.
pub const DEFAULT_MAX_SAMPLES_PER_TICK: usize = 64;

/// Configuration bounds controlling [`IoTracker::tick`] sample emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoTrackerConfig {
    /// Minimum cumulative write delta (in bytes) required to emit a sample.
    pub min_delta_bytes: u64,
    /// Maximum number of top-writer samples returned per tick (`0` disables the cap).
    pub max_samples_per_tick: usize,
}

impl Default for IoTrackerConfig {
    fn default() -> Self {
        Self {
            min_delta_bytes: DEFAULT_MIN_WRITE_DELTA_BYTES,
            max_samples_per_tick: DEFAULT_MAX_SAMPLES_PER_TICK,
        }
    }
}

/// Tracks per-PID cumulative disk write deltas across polling ticks.
#[derive(Debug, Default)]
pub struct IoTracker {
    /// Maps `pid -> (start_time_secs, written_bytes)`.
    prev_written: HashMap<u32, (u64, u64)>,
    prev_tick_at: Option<Instant>,
    config: IoTrackerConfig,
}

impl IoTracker {
    /// Creates an empty [`IoTracker`] with default noise/top-N bounds.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`IoTracker`] using the provided [`IoTrackerConfig`].
    pub fn with_config(config: IoTrackerConfig) -> Self {
        Self {
            prev_written: HashMap::new(),
            prev_tick_at: None,
            config,
        }
    }

    /// Returns the active [`IoTrackerConfig`].
    pub fn config(&self) -> IoTrackerConfig {
        self.config
    }

    /// Returns the number of live PIDs currently tracked in the internal baseline map.
    #[must_use]
    pub fn tracked_pid_count(&self) -> usize {
        self.prev_written.len()
    }

    /// Computes write deltas since the previous tick and returns bounded top [`ProcessWriteSample`]s.
    ///
    /// On the very first call, establishes the baseline map and returns an empty `Vec`.
    /// Dead PIDs not present in `processes` are automatically evicted from internal state,
    /// reused PIDs with a changed `start_time_secs` establish a fresh baseline, and deltas
    /// below `min_delta_bytes` or outside the top `max_samples_per_tick` writers are omitted.
    pub fn tick(&mut self, processes: &[ProcessInfo]) -> Vec<ProcessWriteSample> {
        self.tick_with_entries(
            processes.len(),
            processes.iter().map(|proc| {
                (
                    proc.pid,
                    Cow::Borrowed(proc.name.as_str()),
                    proc.start_time_secs,
                    proc.written_bytes,
                )
            }),
        )
    }

    /// Computes write deltas directly from lightweight `(pid, name, start_time_secs, written_bytes)`
    /// tuples (e.g. from [`crate::ResourceMonitor`]'s already-refreshed process map) without
    /// allocating full [`ProcessInfo`] records or spawning a second OS process scan.
    pub fn tick_with_entries<'a>(
        &mut self,
        count_hint: usize,
        entries: impl IntoIterator<Item = (u32, Cow<'a, str>, u64, u64)>,
    ) -> Vec<ProcessWriteSample> {
        let now_wall = Utc::now();
        let now_mono = Instant::now();
        let elapsed_secs = self
            .prev_tick_at
            .map(|prev| now_mono.duration_since(prev).as_secs_f64().max(0.001))
            .unwrap_or(1.0);

        let had_baseline = self.prev_tick_at.is_some();
        let mut next_written = HashMap::with_capacity(count_hint);
        let mut samples = Vec::new();

        for (pid, name, start_time_secs, written_bytes) in entries {
            next_written.insert(pid, (start_time_secs, written_bytes));
            if !had_baseline {
                continue;
            }
            if let Some(&(prev_start, prev_bytes)) = self.prev_written.get(&pid) {
                let same_instance =
                    prev_start == 0 || start_time_secs == 0 || prev_start == start_time_secs;
                if same_instance && written_bytes > prev_bytes {
                    let delta = written_bytes - prev_bytes;
                    if delta < self.config.min_delta_bytes {
                        continue;
                    }
                    let rate = delta as f64 / elapsed_secs;
                    samples.push(ProcessWriteSample {
                        captured_at: now_wall,
                        pid,
                        app_group: classify_app_group(name.as_ref()),
                        process_name: name.into_owned(),
                        bytes_written_delta: delta,
                        rate_bytes_per_sec: rate,
                    });
                }
            }
        }

        self.prev_written = next_written;
        self.prev_tick_at = Some(now_mono);
        samples.sort_by(|a, b| {
            b.bytes_written_delta
                .cmp(&a.bytes_written_delta)
                .then_with(|| a.pid.cmp(&b.pid))
        });
        if self.config.max_samples_per_tick > 0 && samples.len() > self.config.max_samples_per_tick
        {
            samples.truncate(self.config.max_samples_per_tick);
        }
        samples
    }
}

fn classify_app_group(process_name: &str) -> String {
    let lower = process_name
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches(".exe")
        .to_string();

    if matches!(
        lower.as_str(),
        "cargo" | "rustc" | "rust-analyzer" | "clippy-driver"
    ) {
        return "rust".to_string();
    }
    if matches!(
        lower.as_str(),
        "node" | "npm" | "pnpm" | "yarn" | "bun" | "deno" | "esbuild" | "vite"
    ) {
        return "nodejs".to_string();
    }
    if matches!(
        lower.as_str(),
        "python" | "python3" | "pip" | "pip3" | "uv" | "poetry" | "conda"
    ) {
        return "python".to_string();
    }
    if matches!(
        lower.as_str(),
        "chrome" | "chromium" | "brave" | "firefox" | "firefox-esr" | "safari" | "zen"
    ) {
        return "browser".to_string();
    }
    if matches!(
        lower.as_str(),
        "docker" | "dockerd" | "containerd" | "podman" | "buildkitd"
    ) {
        return "containers".to_string();
    }
    if matches!(
        lower.as_str(),
        "claude" | "codex" | "opencode" | "gemini" | "cursor" | "windsurf" | "aider" | "code"
    ) {
        return "ai-ide".to_string();
    }

    if lower.is_empty() {
        "unknown".to_string()
    } else {
        lower
    }
}

#[cfg(test)]
mod tests {
    use broomie_platform::ProcessStatus;

    use super::*;

    fn proc_with(pid: u32, name: &str, written_bytes: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            name: name.to_string(),
            cmd: vec![name.to_string()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Running,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes,
            start_time_secs: 100,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn io_tracker_caps_samples_to_top_writers_and_filters_subthreshold_deltas() {
        let mut tracker = IoTracker::new();
        assert_eq!(
            tracker.config(),
            IoTrackerConfig {
                min_delta_bytes: DEFAULT_MIN_WRITE_DELTA_BYTES,
                max_samples_per_tick: DEFAULT_MAX_SAMPLES_PER_TICK,
            }
        );

        // 100 processes total: PIDs 1..=90 write >= 1024 bytes, PIDs 91..=100 write < 1024 bytes.
        let baseline: Vec<ProcessInfo> = (1..=100)
            .map(|pid| proc_with(pid, &format!("proc-{pid}"), 10_000))
            .collect();
        assert!(tracker.tick(&baseline).is_empty());

        let next: Vec<ProcessInfo> = (1..=100)
            .map(|pid| {
                let delta = if pid <= 90 {
                    u64::from(pid) * 1024
                } else {
                    512
                };
                proc_with(pid, &format!("proc-{pid}"), 10_000 + delta)
            })
            .collect();
        let emitted = tracker.tick(&next);
        assert_eq!(emitted.len(), DEFAULT_MAX_SAMPLES_PER_TICK);
        // Highest delta first: PID 90 down to PID 27 (64 entries).
        assert_eq!(emitted[0].pid, 90);
        assert_eq!(emitted[0].bytes_written_delta, 90 * 1024);
        assert_eq!(emitted[DEFAULT_MAX_SAMPLES_PER_TICK - 1].pid, 27);
        assert!(
            emitted
                .iter()
                .all(|s| s.bytes_written_delta >= DEFAULT_MIN_WRITE_DELTA_BYTES),
            "sub-threshold writers must be filtered out"
        );

        // Custom config allows smaller thresholds and tighter caps.
        let mut custom = IoTracker::with_config(IoTrackerConfig {
            min_delta_bytes: 1,
            max_samples_per_tick: 3,
        });
        assert!(
            custom
                .tick(&[
                    proc_with(1, "a", 100),
                    proc_with(2, "b", 100),
                    proc_with(3, "c", 100),
                    proc_with(4, "d", 100),
                ])
                .is_empty()
        );
        let custom_emitted = custom.tick(&[
            proc_with(1, "a", 110),
            proc_with(2, "b", 300),
            proc_with(3, "c", 150),
            proc_with(4, "d", 400),
        ]);
        let pids: Vec<u32> = custom_emitted.iter().map(|s| s.pid).collect();
        assert_eq!(pids, vec![4, 2, 3]);
    }
}
