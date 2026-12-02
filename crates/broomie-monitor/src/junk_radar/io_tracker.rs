use std::collections::HashMap;
use std::time::Instant;

use broomie_platform::ProcessInfo;
use broomie_storage::ProcessWriteSample;
use chrono::Utc;

/// Tracks per-PID cumulative disk write deltas across polling ticks.
#[derive(Debug, Default)]
pub struct IoTracker {
    /// Maps `pid -> (start_time_secs, written_bytes)`.
    prev_written: HashMap<u32, (u64, u64)>,
    prev_tick_at: Option<Instant>,
}

impl IoTracker {
    /// Creates an empty [`IoTracker`] with no prior baseline.
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes write deltas since the previous tick and returns non-zero [`ProcessWriteSample`]s.
    ///
    /// On the very first call, establishes the baseline map and returns an empty `Vec`.
    /// Dead PIDs not present in `processes` are automatically evicted from internal state,
    /// and reused PIDs with a changed `start_time_secs` establish a fresh baseline.
    pub fn tick(&mut self, processes: &[ProcessInfo]) -> Vec<ProcessWriteSample> {
        let now_wall = Utc::now();
        let now_mono = Instant::now();
        let elapsed_secs = self
            .prev_tick_at
            .map(|prev| now_mono.duration_since(prev).as_secs_f64().max(0.001))
            .unwrap_or(1.0);

        let had_baseline = self.prev_tick_at.is_some();
        let mut next_written = HashMap::with_capacity(processes.len());
        let mut samples = Vec::new();

        for proc in processes {
            next_written.insert(proc.pid, (proc.start_time_secs, proc.written_bytes));
            if !had_baseline {
                continue;
            }
            if let Some(&(prev_start, prev_bytes)) = self.prev_written.get(&proc.pid) {
                let same_instance = prev_start == 0
                    || proc.start_time_secs == 0
                    || prev_start == proc.start_time_secs;
                if same_instance && proc.written_bytes > prev_bytes {
                    let delta = proc.written_bytes - prev_bytes;
                    let rate = delta as f64 / elapsed_secs;
                    samples.push(ProcessWriteSample {
                        captured_at: now_wall,
                        pid: proc.pid,
                        process_name: proc.name.clone(),
                        app_group: classify_app_group(&proc.name),
                        bytes_written_delta: delta,
                        rate_bytes_per_sec: rate,
                    });
                }
            }
        }

        self.prev_written = next_written;
        self.prev_tick_at = Some(now_mono);
        samples.sort_by_key(|a| std::cmp::Reverse(a.bytes_written_delta));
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
